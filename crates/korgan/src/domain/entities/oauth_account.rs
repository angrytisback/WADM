//! External `OAuth2` account linkage domain entity and provider taxonomy.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::errors::DomainError;
use crate::domain::value_objects::{OAuthAccountId, UserId};

/// Supported external `OAuth2` / OIDC identity providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthProvider {
    /// Google Identity Services / `OpenID` Connect.
    Google,
    /// GitHub OAuth Apps.
    GitHub,
    /// Sign in with Apple (`OpenID` Connect + ES256 client secret).
    Apple,
}

impl OAuthProvider {
    /// Canonical lowercase string identifier matching database representation.
    #[inline]
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::GitHub => "github",
            Self::Apple => "apple",
        }
    }

    /// Parses a string into an [`OAuthProvider`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidOAuthProvider`] if the string does not match a known provider.
    #[inline]
    pub fn parse(s: &str) -> Result<Self, DomainError> {
        if s.eq_ignore_ascii_case("google") {
            Ok(Self::Google)
        } else if s.eq_ignore_ascii_case("github") {
            Ok(Self::GitHub)
        } else if s.eq_ignore_ascii_case("apple") {
            Ok(Self::Apple)
        } else {
            Err(DomainError::InvalidOAuthProvider {
                provider: s.to_owned(),
            })
        }
    }
}

impl fmt::Display for OAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OAuthProvider {
    type Err = DomainError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Links an internal [`User`](crate::domain::entities::User) account to an external Identity Provider account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthAccount {
    /// Unique identifier for this linkage record (RFC 9562 `UUIDv7`).
    pub id: OAuthAccountId,
    /// Internal user account ID.
    pub user_id: UserId,
    /// External provider identity.
    pub provider: OAuthProvider,
    /// Stable external user identifier issued by the identity provider (e.g. Google sub, GitHub id).
    pub provider_user_id: String,
    /// Link creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

impl OAuthAccount {
    /// Creates a new OAuth account linkage for `user_id`.
    #[must_use]
    pub fn new(
        user_id: UserId,
        provider: OAuthProvider,
        provider_user_id: impl Into<String>,
    ) -> Self {
        Self {
            id: OAuthAccountId::new(),
            user_id,
            provider,
            provider_user_id: provider_user_id.into(),
            created_at: Utc::now(),
        }
    }
}
