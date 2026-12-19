//! Provider-independent DNS management: record types, a pure planner and the
//! `DnsProvider` abstraction that concrete providers (Cloudflare, Hetzner) implement.

pub mod cloudflare;
pub mod credentials;
pub mod db;
pub mod hetzner;
pub mod planner;
pub mod plans;
pub mod service;
pub mod verify;
pub mod wizards;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use planner::{plan, PlanAction, PlanItem};

/// Default TTL (seconds) for records created by WADM wizards.
pub const DEFAULT_TTL: u32 = 300;
/// Comment attached to every record WADM creates; revert only touches these.
pub const MANAGED_COMMENT: &str = "managed by wadm";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Srv,
    Caa,
}

impl RecordType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredRecord {
    #[serde(rename = "type")]
    pub rtype: RecordType,
    pub name: String,
    pub content: String,
    pub ttl: u32,
    pub priority: Option<u16>,
    pub proxied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub id: String,
    #[serde(rename = "type")]
    pub rtype: RecordType,
    pub name: String,
    pub content: String,
    pub ttl: u32,
    pub priority: Option<u16>,
    pub proxied: bool,
    /// True when the record carries WADM's ownership comment.
    pub managed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    pub id: String,
    pub name: String,
}

/// Errors from DNS operations. `Display` output is safe to show to users and
/// must never contain credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    Unauthorized,
    MissingPermission(String),
    NotFound(String),
    RateLimited,
    Upstream(String),
    Invalid(String),
    /// The request is valid but clashes with the current state (e.g. already running).
    Conflict(String),
    /// A prerequisite outside DNS is missing (e.g. the mail container is not running).
    NotReady {
        message: String,
        fix: String,
    },
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "The DNS provider rejected the API token"),
            Self::MissingPermission(p) => write!(f, "The API token lacks permission: {p}"),
            Self::NotFound(what) => write!(f, "Not found: {what}"),
            Self::RateLimited => write!(f, "The DNS provider is rate limiting requests"),
            Self::Upstream(msg) => write!(f, "DNS provider error: {msg}"),
            Self::Invalid(msg) => write!(f, "Invalid DNS input: {msg}"),
            Self::Conflict(msg) => write!(f, "{msg}"),
            Self::NotReady { message, .. } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for DnsError {}

#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Verifies the token and returns the zones it can edit. Fails with
    /// `MissingPermission` when no zone is editable.
    async fn verify_token(&self) -> Result<Vec<Zone>, DnsError>;
    async fn list_zones(&self) -> Result<Vec<Zone>, DnsError>;
    async fn list_records(&self, zone_id: &str) -> Result<Vec<DnsRecord>, DnsError>;
    async fn create_record(
        &self,
        zone_id: &str,
        record: &DesiredRecord,
    ) -> Result<DnsRecord, DnsError>;
    async fn update_record(
        &self,
        zone_id: &str,
        record_id: &str,
        record: &DesiredRecord,
    ) -> Result<DnsRecord, DnsError>;
    async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), DnsError>;
}

/// Lowercases, strips a trailing dot and converts to punycode. Underscore
/// labels (`_dmarc`, `_acme-challenge`) are allowed.
pub fn normalize_name(input: &str) -> Result<String, DnsError> {
    let trimmed = input.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(DnsError::Invalid("empty DNS name".into()));
    }
    let ascii = idna::domain_to_ascii(trimmed)
        .map_err(|_| DnsError::Invalid(format!("'{input}' is not a valid DNS name")))?
        .to_ascii_lowercase();
    if ascii.len() > 253 {
        return Err(DnsError::Invalid(
            "DNS name is longer than 253 characters".into(),
        ));
    }
    for label in ascii.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !valid {
            return Err(DnsError::Invalid(format!(
                "'{input}' is not a valid DNS name"
            )));
        }
    }
    Ok(ascii)
}

/// True when `name` is the zone apex or a subdomain of it (label boundary).
pub fn in_zone(name: &str, zone: &str) -> bool {
    name == zone
        || name
            .strip_suffix(zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
}
