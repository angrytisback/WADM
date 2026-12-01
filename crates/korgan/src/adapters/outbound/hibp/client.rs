//! Have I Been Pwned k-Anonymity v1 client adapter.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::Client;
use reqwest::header::{HeaderMap, HeaderValue, USER_AGENT};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::adapters::outbound::http_client::{
    MAX_OUTBOUND_RESPONSE_BYTES, create_hardened_client_builder, is_https_url,
    read_response_body_limited,
};
use crate::domain::value_objects::RawPassword;
use crate::ports::errors::PortError;
use crate::ports::services::HibpClient;

const USER_AGENT_VALUE: &str = "korgan-security-checker/0.1";
const DEFAULT_HIBP_TIMEOUT: Duration = Duration::from_secs(3);

/// Production HIBP client communicating with the k-Anonymity range API.
#[derive(Debug, Clone)]
pub struct ReqwestHibpClient {
    client: Client,
    endpoint: String,
    fail_open: bool,
}

impl ReqwestHibpClient {
    /// Creates a new [`ReqwestHibpClient`] pointing to the given endpoint with default
    /// timeout (`3s`) and fail-closed (`fail_open = false`) behavior.
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if the hardened HTTP client cannot be built; it
    /// never falls back to an unhardened client.
    pub fn new(endpoint: impl Into<String>) -> Result<Self, PortError> {
        Self::with_options(endpoint, DEFAULT_HIBP_TIMEOUT, false)
    }

    /// Creates a new [`ReqwestHibpClient`] honoring configured request timeout and `fail_open` policy.
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if `timeout` is zero or the hardened HTTP client cannot be built.
    pub fn with_options(
        endpoint: impl Into<String>,
        timeout: Duration,
        fail_open: bool,
    ) -> Result<Self, PortError> {
        if timeout.is_zero() {
            return Err(PortError::external_service(
                "hibp",
                "HIBP timeout must be greater than zero",
                None,
            ));
        }

        let ep = endpoint.into();
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
        // Ask HIBP to pad the range response so its size does not leak how many
        // suffixes share our 5-char prefix. Padding rows carry a count of 0.
        headers.insert("add-padding", HeaderValue::from_static("true"));

        let allow_http = !is_https_url(&ep);
        let client = create_hardened_client_builder(allow_http)
            .timeout(timeout)
            .default_headers(headers)
            .build()
            .map_err(|e| {
                PortError::external_service(
                    "hibp",
                    format!("failed to initialize HTTP client: {e}"),
                    Some(Box::new(e)),
                )
            })?;

        Ok(Self {
            client,
            endpoint: ep,
            fail_open,
        })
    }

    /// Computes the uppercase SHA-1 hash of the password and splits into `(prefix, suffix)`.
    #[must_use]
    pub fn compute_prefix_and_suffix(password: &RawPassword) -> (String, String) {
        let mut hasher = Sha1::new();
        hasher.update(password.as_bytes());
        let digest = hasher.finalize();
        let hex = Zeroizing::new(format!("{digest:X}"));
        hex.split_at_checked(5).map_or_else(
            || (hex.as_str().to_owned(), String::new()),
            |(prefix, suffix)| (prefix.to_owned(), suffix.to_owned()),
        )
    }

    async fn query_range(&self, password: &RawPassword) -> Result<bool, PortError> {
        let (prefix, raw_suffix) = Self::compute_prefix_and_suffix(password);
        let suffix = Zeroizing::new(raw_suffix);
        let url = format!("{}/{prefix}", self.endpoint.trim_end_matches('/'));

        let response = self.client.get(&url).send().await.map_err(|e| {
            PortError::external_service(
                "hibp",
                format!("failed to query HIBP range API: {e}"),
                Some(Box::new(e)),
            )
        })?;

        let status = response.status();
        if !status.is_success() {
            return Err(PortError::external_service(
                "hibp",
                format!("HIBP range API returned unexpected status {status}"),
                None,
            ));
        }

        let body_bytes =
            read_response_body_limited("hibp", response, MAX_OUTBOUND_RESPONSE_BYTES).await?;

        let body = std::str::from_utf8(&body_bytes).map_err(|e| {
            PortError::external_service(
                "hibp",
                format!("failed to decode HIBP response as UTF-8: {e}"),
                Some(Box::new(e)),
            )
        })?;

        Ok(range_body_contains_suffix(body, suffix.as_bytes()))
    }
}

/// Returns `true` when `body` (an HIBP range response) lists `suffix` with a
/// non-zero count. Rows with a count of 0 are `Add-Padding` filler.
fn range_body_contains_suffix(body: &str, suffix: &[u8]) -> bool {
    body.lines().any(|line| {
        let Some((entry_suffix, count)) = line.trim().split_once(':') else {
            return false;
        };
        if count.trim().parse::<u64>().is_ok_and(|n| n == 0) {
            return false;
        }
        let entry = entry_suffix.trim().as_bytes();
        entry.len() == suffix.len() && bool::from(entry.ct_eq(suffix))
    })
}

#[async_trait]
impl HibpClient for ReqwestHibpClient {
    async fn is_password_breached(&self, password: &RawPassword) -> Result<bool, PortError> {
        match self.query_range(password).await {
            Ok(breached) => Ok(breached),
            Err(err) if self.fail_open => {
                metrics::counter!("korgan_hibp_failures_total", "policy" => "fail_open")
                    .increment(1);
                tracing::warn!(
                    error = %err,
                    "HIBP breached-password check failed; proceeding because hibp.fail_open = true"
                );
                Ok(false)
            }
            Err(err) => {
                metrics::counter!("korgan_hibp_failures_total", "policy" => "fail_closed")
                    .increment(1);
                Err(err)
            }
        }
    }
}

/// No-op HIBP client for environments where breached-password screening is disabled.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopHibpClient;

#[async_trait]
impl HibpClient for NoopHibpClient {
    async fn is_password_breached(&self, _password: &RawPassword) -> Result<bool, PortError> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn computes_sha1_prefix_and_suffix_correctly() -> TestResult {
        // "password" SHA-1: 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let pwd = RawPassword::new("password")?;
        let (prefix, suffix) = ReqwestHibpClient::compute_prefix_and_suffix(&pwd);

        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        Ok(())
    }

    #[test]
    fn padding_rows_with_zero_count_are_never_a_match() {
        let body =
            "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n";
        assert!(range_body_contains_suffix(
            body,
            b"0018A45C4D1DEF81644B54AB7F969B88D65"
        ));
        assert!(!range_body_contains_suffix(
            body,
            b"00D4F6E8FA6EECAD2A3AA415EEC418D38EC"
        ));
        assert!(!range_body_contains_suffix(
            body,
            b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        ));
        assert!(!range_body_contains_suffix("garbage-without-colon", b"X"));
    }

    #[tokio::test]
    async fn noop_client_always_returns_false() -> TestResult {
        let client = NoopHibpClient;
        let pwd = RawPassword::new("password123")?;
        let breached = client.is_password_breached(&pwd).await?;
        assert!(!breached);
        Ok(())
    }
}
