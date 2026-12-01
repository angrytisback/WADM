//! Data transfer objects for `OAuth2` social authentication.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::domain::entities::OAuthProvider;
use crate::domain::value_objects::RequestId;

/// Result returned when generating an external `OAuth2` authorization URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthUrlResult {
    /// Target provider authorization endpoint with query parameters.
    pub url: String,
    /// Anti-CSRF state token stored in cache.
    pub state: String,
}

/// Command to process an external `OAuth2` identity provider callback.
#[derive(Clone)]
pub struct OAuthCallbackCommand {
    /// Target identity provider.
    pub provider: OAuthProvider,
    /// Authorization code issued by provider.
    pub code: String,
    /// Anti-CSRF state parameter returned by provider.
    pub state: String,
    /// Anti-CSRF state parameter retrieved from client browser cookie (__Host-oauth_state).
    pub cookie_state: Option<String>,
    /// Client IP address.
    pub ip_address: IpAddr,
    /// Client User-Agent header.
    pub user_agent: Option<String>,
    /// Client device description.
    pub device_name: Option<String>,
    /// Correlation request identifier.
    pub request_id: RequestId,
}

impl std::fmt::Debug for OAuthCallbackCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthCallbackCommand")
            .field("provider", &self.provider)
            .field("code", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .field("cookie_state", &"[REDACTED]")
            .field("ip_address", &self.ip_address)
            .field("user_agent", &self.user_agent)
            .field("device_name", &self.device_name)
            .field("request_id", &self.request_id)
            .finish()
    }
}

impl Drop for OAuthCallbackCommand {
    fn drop(&mut self) {
        self.code.zeroize();
        self.state.zeroize();
        if let Some(ref mut cs) = self.cookie_state {
            cs.zeroize();
        }
    }
}
