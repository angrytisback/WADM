//! Strongly-typed, hierarchical application configuration.
//!
//! Layers, from lowest to highest precedence:
//!
//! 1. `config/default.toml` (embedded into the binary at compile time)
//! 2. an optional file named by `KORGAN_CONFIG_FILE`
//! 3. process environment (after `.env` has been loaded by the caller):
//!    `KORGAN__<SECTION>__<KEY>` plus the aliases `DATABASE_URL`, `REDIS_URL`,
//!    `MAIL_PROVIDER`, `HIBP_ENABLED` and `TOKEN_DELIVERY_MODE`.
//!
//! All secrets are held as [`SecretString`] so that `Debug` output and
//! accidental logging never reveal them. [`Settings::validate`] runs after
//! deserialization and reports **every** problem at once.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
};
use chrono::{DateTime, Utc};
use config::{Config, Environment, File, FileFormat};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use ipnetwork::IpNetwork;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Embedded base configuration.
const DEFAULT_CONFIG_TOML: &str = include_str!("../config/default.toml");

/// Prefix of generic environment overrides (`KORGAN__SERVER__PORT`, ...).
const ENV_PREFIX: &str = "KORGAN";
/// Separator between prefix / section / key in environment variable names.
const ENV_SEPARATOR: &str = "__";
/// Environment variable naming an additional configuration file.
const CONFIG_FILE_ENV: &str = "KORGAN_CONFIG_FILE";

/// Short, well-known environment variable aliases and the canonical variable
/// each one maps to. An explicit canonical variable always wins.
const ENV_ALIASES: &[(&str, &str)] = &[
    ("DATABASE_URL", "KORGAN__DATABASE__URL"),
    ("REDIS_URL", "KORGAN__REDIS__URL"),
    ("MAIL_PROVIDER", "KORGAN__MAIL__PROVIDER"),
    ("HIBP_ENABLED", "KORGAN__HIBP__ENABLED"),
    ("TOKEN_DELIVERY_MODE", "KORGAN__AUTH__TOKEN_DELIVERY_MODE"),
    (
        "KORGAN__OAUTH__GOOGLE_CLIENT_ID",
        "KORGAN__OAUTH__GOOGLE__CLIENT_ID",
    ),
    (
        "KORGAN__OAUTH__GOOGLE_CLIENT_SECRET",
        "KORGAN__OAUTH__GOOGLE__CLIENT_SECRET",
    ),
    (
        "KORGAN__OAUTH__GITHUB_CLIENT_ID",
        "KORGAN__OAUTH__GITHUB__CLIENT_ID",
    ),
    (
        "KORGAN__OAUTH__GITHUB_CLIENT_SECRET",
        "KORGAN__OAUTH__GITHUB__CLIENT_SECRET",
    ),
    (
        "KORGAN__OAUTH__APPLE_CLIENT_ID",
        "KORGAN__OAUTH__APPLE__CLIENT_ID",
    ),
    (
        "KORGAN__OAUTH__APPLE_TEAM_ID",
        "KORGAN__OAUTH__APPLE__TEAM_ID",
    ),
    (
        "KORGAN__OAUTH__APPLE_KEY_ID",
        "KORGAN__OAUTH__APPLE__KEY_ID",
    ),
    (
        "KORGAN__OAUTH__APPLE_PRIVATE_KEY_PEM",
        "KORGAN__OAUTH__APPLE__PRIVATE_KEY_PEM",
    ),
    ("KORGAN__WEBAUTHN_RP_ID", "KORGAN__WEBAUTHN__RP_ID"),
    ("KORGAN__WEBAUTHN_RP_ORIGIN", "KORGAN__WEBAUTHN__RP_ORIGIN"),
    (
        "KORGAN__WEBAUTHN_ALLOWED_ORIGINS",
        "KORGAN__WEBAUTHN__ALLOWED_ORIGINS",
    ),
];

/// OWASP ASVS / project minimums for Argon2id.
const ARGON2_MIN_MEMORY_KIB: u32 = 19_456;
const ARGON2_MIN_ITERATIONS: u32 = 2;
/// Upper bound on the access token lifetime (RFC 9068 tokens are short-lived).
const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 3_600;

/// Upper bound (10 years) for every other lifetime/lockout setting. Far below the point where
/// calendar arithmetic could overflow, and far beyond any sensible policy.
const MAX_LIFETIME_SECS: u64 = 10 * 365 * 24 * 3_600;

/// Upper bound (one day) for server request/shutdown timeouts.
const MAX_SERVER_TIMEOUT_SECS: u64 = 86_400;

/// Upper bound for the account-deletion grace period.
const MAX_DELETION_GRACE_DAYS: u32 = 3_650;
/// Required AES-256 key length in bytes.
const AES_256_KEY_LEN: usize = 32;

/// Errors produced while loading or validating configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The layered sources could not be read or deserialized.
    #[error("failed to load configuration: {0}")]
    Load(#[from] config::ConfigError),

    /// The configuration was well-formed but violates one or more rules.
    #[error("invalid configuration: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

/// Base64 body of the throwaway Ed25519 test key; never accepted in production.
const KNOWN_TEST_ED25519_KEY_BODY: &str =
    "MC4CAQAwBQYDK2VwBCIEIFSBy32VLsvjiPTGXm9ph2VZP5r6FjDhPLO303Qtn3P7";
/// Throwaway AES-256 master key used by tests; never accepted in production.
const KNOWN_TEST_AES_KEY: &str = "EoX9enVeNrsuJbH6JMOBqg7qEq9/41ceeI0Q6S4lyAA=";

/// Deployment environment. `production` enables stricter validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppEnvironment {
    /// Local development.
    Development,
    /// Production deployment.
    Production,
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Human-friendly multi-line console output.
    Pretty,
    /// One JSON object per line for log shippers.
    Json,
}

/// How access / refresh tokens are delivered to and read from clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenDeliveryMode {
    /// Cookies for web clients, JSON payload + `Authorization` header otherwise.
    Dual,
    /// JSON payload + `Authorization: Bearer` only.
    HeaderOnly,
    /// `HttpOnly` cookies only.
    CookieOnly,
}

/// Outbound e-mail provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailProvider {
    /// Writes e-mails to the log (development only).
    Console,
    /// Generic SMTP relay.
    Smtp,
    /// Resend HTTP API.
    Resend,
    /// Amazon SES.
    Ses,
}

/// SMTP transport security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    /// Plaintext (local Mailpit only).
    None,
    /// Opportunistic upgrade via `STARTTLS`.
    Starttls,
    /// Implicit TLS.
    Tls,
}

/// Root configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// HTTP server settings.
    pub server: ServerSettings,
    /// Logging / tracing settings.
    pub telemetry: TelemetrySettings,
    /// PostgreSQL settings.
    pub database: DatabaseSettings,
    /// Redis / Valkey settings.
    pub redis: RedisSettings,
    /// Cryptographic parameters and key material.
    pub crypto: CryptoSettings,
    /// Authentication policy.
    pub auth: AuthSettings,
    /// Outbound mail settings.
    pub mail: MailSettings,
    /// Have I Been Pwned settings.
    pub hibp: HibpSettings,
    /// Rate limiting settings.
    pub rate_limit: RateLimitSettings,
    /// External OAuth2 identity provider settings.
    pub oauth: OAuthSettings,
    /// WebAuthn / Passkeys settings.
    pub webauthn: WebauthnSettings,
    /// Background workers and event queue tuning.
    #[serde(default)]
    pub workers: WorkerSettings,
}

/// Background workers and event queue tuning.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WorkerSettings {
    /// Capacity of the bounded in-memory event queue (e-mail events, and audit
    /// events when the durable outbox is unavailable).
    pub event_queue_capacity: usize,
    /// Audit entries moved into the hash chain per transaction.
    pub audit_outbox_batch_size: u32,
    /// Maximum delay before queued audit entries are picked up (also covers
    /// entries enqueued by other replicas).
    pub audit_outbox_poll_ms: u64,
    /// Interval between retention GC runs.
    pub gc_interval_secs: u64,
    /// Maximum rows purged per GC step.
    pub gc_batch_size: u32,
    /// Age after which never-verified accounts are purged.
    pub unverified_retention_secs: u64,
    /// Time allowed for in-flight shielded tasks to finish during shutdown.
    pub shutdown_drain_secs: u64,
}

impl Default for WorkerSettings {
    fn default() -> Self {
        Self {
            event_queue_capacity: 1024,
            audit_outbox_batch_size: 200,
            audit_outbox_poll_ms: 1_000,
            gc_interval_secs: 3_600,
            gc_batch_size: 500,
            unverified_retention_secs: 7 * 24 * 3_600,
            shutdown_drain_secs: 10,
        }
    }
}

impl WorkerSettings {
    /// Interval between retention GC runs.
    #[must_use]
    pub const fn gc_interval(&self) -> Duration {
        Duration::from_secs(self.gc_interval_secs)
    }

    /// Age after which never-verified accounts are purged.
    #[must_use]
    pub const fn unverified_retention(&self) -> Duration {
        Duration::from_secs(self.unverified_retention_secs)
    }

    /// Time allowed for in-flight shielded tasks to finish during shutdown.
    #[must_use]
    pub const fn shutdown_drain(&self) -> Duration {
        Duration::from_secs(self.shutdown_drain_secs)
    }
}

/// Default in-flight request cap (generous: shedding is a last-resort safety net).
const fn default_max_concurrent_requests() -> usize {
    4096
}

/// HTTP server settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    /// Interface to bind.
    pub host: String,
    /// TCP port to bind.
    pub port: u16,
    /// Deployment environment.
    pub environment: AppEnvironment,
    /// Externally reachable base URL (used in e-mail links).
    pub public_base_url: String,
    /// Exact CORS origins (TOML array, or a comma-separated string from the
    /// environment).
    #[serde(deserialize_with = "deserialize_string_list")]
    pub cors_allowed_origins: Vec<String>,
    /// Maximum accepted request body size.
    pub request_body_limit_bytes: usize,
    /// Per-request timeout.
    pub request_timeout_secs: u64,
    /// Maximum number of requests processed concurrently; beyond it requests are shed
    /// with `503` + `Retry-After` (health and metrics probes are exempt).
    #[serde(default = "default_max_concurrent_requests")]
    pub max_concurrent_requests: usize,
    /// Time allowed for in-flight requests during graceful shutdown.
    pub shutdown_grace_secs: u64,
    /// Optional `ip:port` of a dedicated listener for `/metrics`. When set,
    /// metrics are no longer served on the public listener.
    #[serde(default)]
    pub metrics_addr: Option<String>,
    /// Optional trusted reverse-proxy header for client IP extraction
    /// (e.g. `CF-Connecting-IP`, `X-Real-IP`, `X-Forwarded-For`).
    /// When unset (and `rate_limit.trust_proxy_headers` is `false`), proxy
    /// headers are ignored and only the direct socket peer IP is used.
    #[serde(default)]
    pub trusted_proxy_header: Option<String>,
    /// Optional CIDR allow-list of reverse proxies permitted to supply the
    /// trusted proxy header (TOML array or comma-separated env string).
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub trusted_proxy_cidrs: Vec<String>,
    /// Whether `/docs`, `/openapi.json`, and `/api-docs/openapi.json` are
    /// served on the public listener. Defaults to `true` in non-production
    /// environments and `false` in production unless explicitly overridden.
    #[serde(default)]
    pub expose_docs: Option<bool>,
}

/// Logging / tracing settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySettings {
    /// Output format.
    pub log_format: LogFormat,
    /// `EnvFilter` directive used when `RUST_LOG` is unset.
    pub log_filter: String,
}

/// PostgreSQL settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSettings {
    /// Connection URL (contains credentials).
    pub url: SecretString,
    /// Maximum pool size.
    pub max_connections: u32,
    /// Minimum idle connections.
    pub min_connections: u32,
    /// Pool acquire timeout.
    pub acquire_timeout_secs: u64,
    /// Idle connection timeout.
    pub idle_timeout_secs: u64,
    /// Whether embedded migrations run at startup.
    pub run_migrations: bool,
    /// Server-side `statement_timeout` applied to every pooled connection
    /// (`0` disables it).
    #[serde(default = "default_statement_timeout_secs")]
    pub statement_timeout_secs: u64,
}

const fn default_statement_timeout_secs() -> u64 {
    15
}

/// Redis / Valkey settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisSettings {
    /// Connection URL (may contain credentials).
    pub url: SecretString,
    /// Connection pool size.
    pub pool_size: usize,
    /// Connect timeout.
    pub connect_timeout_secs: u64,
    /// Prefix applied to every key.
    pub key_prefix: String,
}

/// A retired Ed25519 public verifying key retained for zero-downtime JWKS rotation.
///
/// Key material is zeroized from memory on drop.
#[derive(Clone, PartialEq, Eq, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PreviousEd25519PublicKey {
    /// Key identifier (`kid`) matching JWT headers signed with this retired key.
    pub kid: String,
    /// SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----...`) or raw 32-byte Base64/Base64URL public key.
    pub public_key_pem: String,
    /// Optional UTC expiration timestamp after which this retired key is neither
    /// published in JWKS nor accepted for JWT verification.
    #[serde(default)]
    #[zeroize(skip)]
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for PreviousEd25519PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreviousEd25519PublicKey")
            .field("kid", &self.kid)
            .field("public_key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Cryptographic parameters and key material.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoSettings {
    /// Argon2id memory cost in KiB.
    pub argon2_memory_kib: u32,
    /// Argon2id iteration count.
    pub argon2_iterations: u32,
    /// Argon2id degree of parallelism.
    pub argon2_parallelism: u32,
    /// Maximum concurrent Argon2id hashing/verification operations to prevent CPU starvation and OOM.
    #[serde(default = "default_argon2_max_concurrency")]
    pub argon2_max_concurrency: usize,
    /// `kid` published in the JWKS document.
    pub ed25519_key_id: String,
    /// PKCS#8 PEM encoded Ed25519 private key (`\n` escapes accepted).
    pub ed25519_private_key_pem: SecretString,
    /// Retired Ed25519 public verifying keys for zero-downtime JWKS rotation.
    #[serde(default, deserialize_with = "deserialize_previous_ed25519_keys")]
    pub previous_ed25519_public_keys: Vec<PreviousEd25519PublicKey>,
    /// Maximum retention window (in seconds) for retired JWKS verifying keys (default: 7 days, max: 30 days).
    #[serde(default = "default_retired_key_max_ttl_secs")]
    pub retired_key_max_ttl_secs: u64,
    /// Base64 encoded 32-byte AES-256-GCM master key.
    pub aes_master_key: SecretString,
}

const fn default_argon2_max_concurrency() -> usize {
    16
}

const fn default_retired_key_max_ttl_secs() -> u64 {
    7 * 24 * 3600
}

/// Decoded retired Ed25519 verifying key with its `kid` and optional expiration.
pub type DecodedRetiredEd25519Key = (String, VerifyingKey, Option<DateTime<Utc>>);

impl CryptoSettings {
    /// Returns the Ed25519 PEM with literal `\n` escape sequences expanded.
    #[must_use]
    pub fn normalized_ed25519_pem(&self) -> SecretString {
        SecretString::from(
            self.ed25519_private_key_pem
                .expose_secret()
                .replace("\\n", "\n"),
        )
    }

    /// Parses and validates all configured retired Ed25519 public keys.
    ///
    /// Accepts either SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----`) or
    /// raw 32-byte standard/URL-safe Base64 encodings.
    ///
    /// # Errors
    ///
    /// Returns an error message when any entry has an empty/duplicate `kid`,
    /// collides with the active `ed25519_key_id`, or contains invalid key bytes.
    pub fn decode_previous_ed25519_public_keys(
        &self,
    ) -> Result<Vec<DecodedRetiredEd25519Key>, String> {
        let mut seen_kids = HashSet::with_capacity(self.previous_ed25519_public_keys.len() + 1);
        seen_kids.insert(self.ed25519_key_id.as_str());

        let mut decoded = Vec::with_capacity(self.previous_ed25519_public_keys.len());
        for (idx, entry) in self.previous_ed25519_public_keys.iter().enumerate() {
            let kid = entry.kid.trim();
            if kid.is_empty() {
                return Err(format!(
                    "crypto.previous_ed25519_public_keys[{idx}].kid must not be empty"
                ));
            }
            if !seen_kids.insert(kid) {
                return Err(format!(
                    "crypto.previous_ed25519_public_keys contains duplicate or active kid '{kid}'"
                ));
            }

            let normalized = Zeroizing::new(entry.public_key_pem.replace("\\n", "\n"));
            let trimmed = normalized.trim();
            let verifying_key = if trimmed.contains("BEGIN PUBLIC KEY") {
                VerifyingKey::from_public_key_pem(trimmed).map_err(|_| {
                    format!(
                        "crypto.previous_ed25519_public_keys[{idx}] (kid '{kid}') is not a valid SPKI PEM Ed25519 public key"
                    )
                })?
            } else {
                let raw = Zeroizing::new(
                    BASE64_URL_SAFE_NO_PAD
                        .decode(trimmed)
                        .or_else(|_| BASE64_STANDARD.decode(trimmed))
                        .map_err(|_| {
                            format!(
                                "crypto.previous_ed25519_public_keys[{idx}] (kid '{kid}') must be valid SPKI PEM or Base64 Ed25519 public key"
                            )
                        })?,
                );
                let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                    format!(
                        "crypto.previous_ed25519_public_keys[{idx}] (kid '{kid}') must decode to exactly 32 bytes"
                    )
                })?;
                VerifyingKey::from_bytes(&bytes).map_err(|_| {
                    format!(
                        "crypto.previous_ed25519_public_keys[{idx}] (kid '{kid}') is not a valid Ed25519 point"
                    )
                })?
            };

            decoded.push((kid.to_owned(), verifying_key, entry.expires_at));
        }
        Ok(decoded)
    }

    /// Decodes the AES-256-GCM master key; the result is zeroized on drop.
    ///
    /// # Errors
    ///
    /// Returns an error message when the value is not valid Base64 or does not
    /// decode to exactly 32 bytes.
    pub fn decode_aes_master_key(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = Zeroizing::new(
            BASE64_STANDARD
                .decode(self.aes_master_key.expose_secret().trim())
                .map_err(|_| "crypto.aes_master_key must be valid standard Base64".to_owned())?,
        );
        if decoded.len() == AES_256_KEY_LEN {
            Ok(decoded)
        } else {
            Err(format!(
                "crypto.aes_master_key must decode to exactly {AES_256_KEY_LEN} bytes"
            ))
        }
    }
}

/// Authentication policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSettings {
    /// JWT `iss` claim.
    pub issuer: String,
    /// JWT `aud` claim.
    pub audience: String,
    /// Token delivery mode.
    pub token_delivery_mode: TokenDeliveryMode,
    /// Access token lifetime.
    pub access_token_ttl_secs: u64,
    /// Refresh token / session lifetime.
    pub refresh_token_ttl_secs: u64,
    /// E-mail verification token lifetime.
    pub email_verification_ttl_secs: u64,
    /// Password reset token lifetime.
    pub password_reset_ttl_secs: u64,
    /// MFA challenge lifetime.
    pub mfa_challenge_ttl_secs: u64,
    /// Failed logins before temporary lockout.
    pub max_failed_login_attempts: u16,
    /// Lockout duration.
    pub lockout_duration_secs: u64,
    /// Number of previous password hashes retained.
    pub password_history_depth: u16,
    /// Grace period before a `pending_deletion` account is purged.
    pub account_deletion_grace_days: u32,
    /// Shared secret authenticating internal realtime gateways calling `/api/v1/auth/ws-ticket/verify`
    /// (sent as the `X-Gateway-Secret` header, compared in constant time).
    ///
    /// Required (>= 16 characters) in `production`; optional elsewhere, where an unset value
    /// leaves the endpoint unauthenticated (tickets remain single-use, 256-bit and 15 s lived).
    #[serde(default)]
    pub ws_gateway_secret: Option<SecretString>,
}

/// Outbound mail settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailSettings {
    /// Selected provider.
    pub provider: MailProvider,
    /// `From` address.
    pub from_address: String,
    /// `From` display name.
    pub from_name: String,
    /// Application brand name used in transactional e-mails and TOTP issuer.
    #[serde(default = "default_app_name")]
    pub app_name: String,
    /// Optional support contact e-mail displayed in transactional e-mails.
    #[serde(default)]
    pub support_email: Option<String>,
    /// Default template locale (`"en"` or `"tr"`).
    #[serde(default = "default_mail_locale")]
    pub default_locale: String,
    /// Optional filesystem directory containing custom e-mail templates.
    #[serde(default)]
    pub template_dir: Option<String>,
    /// SMTP provider settings.
    pub smtp: SmtpSettings,
    /// Resend provider settings.
    pub resend: ResendSettings,
    /// SES provider settings.
    pub ses: SesSettings,
}

fn default_app_name() -> String {
    "Korgan".to_owned()
}

fn default_mail_locale() -> String {
    "en".to_owned()
}

/// SMTP provider settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpSettings {
    /// Relay host.
    pub host: String,
    /// Relay port.
    pub port: u16,
    /// Transport security.
    pub tls: SmtpTls,
    /// Optional username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional password.
    #[serde(default)]
    pub password: Option<SecretString>,
}

/// Resend provider settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResendSettings {
    /// API base URL.
    pub api_url: String,
    /// API key.
    #[serde(default)]
    pub api_key: Option<SecretString>,
}

/// SES provider settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SesSettings {
    /// AWS region.
    #[serde(default)]
    pub region: Option<String>,
    /// AWS access key id.
    #[serde(default)]
    pub access_key_id: Option<String>,
    /// AWS secret access key.
    #[serde(default)]
    pub secret_access_key: Option<SecretString>,
}

/// Have I Been Pwned settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HibpSettings {
    /// Whether breached-password screening is enabled.
    pub enabled: bool,
    /// Range API base URL.
    pub api_url: String,
    /// Request timeout.
    pub timeout_secs: u64,
    /// Accept passwords when HIBP is unreachable.
    pub fail_open: bool,
}

/// Rate limiting settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitSettings {
    /// Master switch.
    pub enabled: bool,
    /// Sliding window length.
    pub window_secs: u64,
    /// Global per-client budget per window.
    pub global_max_requests: u32,
    /// Login budget per window.
    pub login_max_requests: u32,
    /// Registration budget per window.
    pub register_max_requests: u32,
    /// Forgot-password budget per window.
    pub forgot_password_max_requests: u32,
    /// MFA verification budget per window.
    pub mfa_max_requests: u32,
    /// Password-change budget per window (credential-guessing guard for session holders).
    pub password_change_max_requests: u32,
    /// Password-reset (token redemption) budget per window.
    pub password_reset_max_requests: u32,
    /// Trust `X-Forwarded-For` (only behind a trusted proxy).
    pub trust_proxy_headers: bool,
}

/// External OAuth2 identity provider settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthSettings {
    /// Google OAuth settings.
    pub google: OAuthClientSettings,
    /// GitHub OAuth settings.
    pub github: OAuthClientSettings,
    /// Apple Sign-In OAuth2 / OIDC settings.
    #[serde(default)]
    pub apple: AppleOAuthSettings,
}

/// Settings for an individual OAuth2 identity provider.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthClientSettings {
    /// Whether this provider is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// OAuth2 client identifier.
    #[serde(default)]
    pub client_id: Option<String>,
    /// OAuth2 client secret.
    #[serde(default)]
    pub client_secret: Option<SecretString>,
    /// Configured OAuth2 callback redirect URI.
    #[serde(default)]
    pub redirect_uri: Option<String>,
}

/// Settings for Sign in with Apple (ES256 dynamic `client_secret` + OIDC `id_token`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AppleOAuthSettings {
    /// Whether Apple Sign-In is enabled.
    pub enabled: bool,
    /// Apple Services ID (used as `client_id` and expected `aud` in `id_token`).
    pub client_id: Option<String>,
    /// 10-character Apple Developer Team ID (`iss` in client_secret JWT).
    pub team_id: Option<String>,
    /// 10-character Apple Sign-In Key ID (`kid` in client_secret JWT header).
    pub key_id: Option<String>,
    /// PKCS#8 PEM encoded P-256 private key (`.p8`; `\n` escapes accepted).
    pub private_key_pem: Option<SecretString>,
    /// Configured Apple callback redirect URI (`form_post`).
    pub redirect_uri: Option<String>,
}

impl AppleOAuthSettings {
    /// Returns the P-256 private key PEM with literal `\n` escapes expanded.
    #[must_use]
    pub fn normalized_private_key_pem(&self) -> Option<SecretString> {
        self.private_key_pem
            .as_ref()
            .map(|s| SecretString::from(s.expose_secret().replace("\\n", "\n")))
    }
}

/// WebAuthn / Passkeys Relying Party settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebauthnSettings {
    /// Relying Party identifier (e.g. "localhost" or domain name).
    pub rp_id: String,
    /// Legacy single Relying Party origin (e.g. `http://localhost:8080`).
    /// Used as a single-element list when `allowed_origins` is empty.
    pub rp_origin: String,
    /// Multi-origin allow-list (TOML array or comma-separated env string).
    /// When non-empty, supersedes `rp_origin`.
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub allowed_origins: Vec<String>,
}

impl WebauthnSettings {
    /// Returns the effective list of allowed WebAuthn origins.
    ///
    /// Uses `allowed_origins` when non-empty; otherwise falls back to `[rp_origin]`
    /// for backward compatibility.
    #[must_use]
    pub fn effective_origins(&self) -> Vec<&str> {
        if self.allowed_origins.is_empty() {
            vec![self.rp_origin.as_str()]
        } else {
            self.allowed_origins.iter().map(String::as_str).collect()
        }
    }
}

impl Settings {
    /// Loads and validates configuration from the real process environment.
    ///
    /// The caller is expected to have loaded `.env` beforehand.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a source cannot be read, a required value
    /// (such as a secret) is missing, or validation fails.
    pub fn load() -> Result<Self, ConfigError> {
        Self::load_from_env(std::env::vars().collect())
    }

    /// Loads and validates configuration from an explicit environment map.
    ///
    /// # Errors
    ///
    /// See [`Settings::load`].
    pub fn load_from_env(env: HashMap<String, String>) -> Result<Self, ConfigError> {
        let env = apply_aliases(env);

        let mut builder =
            Config::builder().add_source(File::from_str(DEFAULT_CONFIG_TOML, FileFormat::Toml));

        if let Some(path) = env.get(CONFIG_FILE_ENV).filter(|p| !p.trim().is_empty()) {
            builder = builder.add_source(File::new(path, FileFormat::Toml).required(true));
        }

        builder = builder.add_source(
            Environment::with_prefix(ENV_PREFIX)
                .prefix_separator(ENV_SEPARATOR)
                .separator(ENV_SEPARATOR)
                .source(Some(env)),
        );

        let settings: Self = builder.build()?.try_deserialize()?;
        settings.validate()?;
        Ok(settings)
    }

    /// Validates cross-field and security constraints, reporting all problems.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] listing every violated rule.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut problems = Vec::new();
        self.validate_server(&mut problems);
        self.validate_storage(&mut problems);
        self.validate_crypto(&mut problems);
        self.validate_auth(&mut problems);
        self.validate_mail(&mut problems);
        self.validate_integrations(&mut problems);
        self.validate_oauth(&mut problems);
        self.validate_webauthn(&mut problems);

        if problems.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(problems))
        }
    }

    /// Whether the service runs in the production environment.
    #[must_use]
    pub fn is_production(&self) -> bool {
        self.server.environment == AppEnvironment::Production
    }

    fn validate_server(&self, problems: &mut Vec<String>) {
        let server = &self.server;
        if IpAddr::from_str(&server.host).is_err() {
            problems.push("server.host must be a valid IP address".to_owned());
        }
        if server.port == 0 {
            problems.push("server.port must be non-zero".to_owned());
        }
        if let Some(addr) = &server.metrics_addr
            && addr.parse::<SocketAddr>().is_err()
        {
            problems.push("server.metrics_addr must be a valid ip:port socket address".to_owned());
        }
        if self.is_production() && server.metrics_addr.is_none() {
            problems.push(
                "server.metrics_addr must be set in production (/metrics is unauthenticated and must not be served on the public listener)"
                    .to_owned(),
            );
        }
        if server.request_body_limit_bytes == 0 {
            problems.push("server.request_body_limit_bytes must be greater than zero".to_owned());
        }
        if server.max_concurrent_requests == 0 {
            problems.push("server.max_concurrent_requests must be greater than zero".to_owned());
        }
        if server.request_timeout_secs == 0 {
            problems.push("server.request_timeout_secs must be greater than zero".to_owned());
        }
        for (name, value) in [
            ("server.request_timeout_secs", server.request_timeout_secs),
            ("server.shutdown_grace_secs", server.shutdown_grace_secs),
        ] {
            if value > MAX_SERVER_TIMEOUT_SECS {
                problems.push(format!("{name} must not exceed {MAX_SERVER_TIMEOUT_SECS}"));
            }
        }
        if self.telemetry.log_filter.trim().is_empty() {
            problems.push("telemetry.log_filter must not be empty".to_owned());
        }

        check_origin(
            "server.public_base_url",
            &server.public_base_url,
            self.is_production(),
            problems,
        );
        for origin in &server.cors_allowed_origins {
            if origin == "*" {
                problems.push(
                    "server.cors_allowed_origins must not contain `*` (credentials are enabled)"
                        .to_owned(),
                );
            } else {
                check_origin(
                    "server.cors_allowed_origins",
                    origin,
                    self.is_production(),
                    problems,
                );
            }
        }
        if let Some(ref header) = server.trusted_proxy_header {
            let trimmed = header.trim();
            if trimmed.is_empty() || http::HeaderName::from_bytes(trimmed.as_bytes()).is_err() {
                problems.push(
                    "server.trusted_proxy_header must be a valid HTTP header name".to_owned(),
                );
            }
        }
        for cidr in &server.trusted_proxy_cidrs {
            if cidr.parse::<IpNetwork>().is_err() {
                problems.push(format!(
                    "server.trusted_proxy_cidrs contains invalid CIDR/IP '{cidr}'"
                ));
            }
        }
        if (server.trusted_proxy_header.is_some() || self.rate_limit.trust_proxy_headers)
            && server.trusted_proxy_cidrs.is_empty()
        {
            problems.push(
                "server.trusted_proxy_cidrs must not be empty when proxy IP headers are trusted"
                    .to_owned(),
            );
        }
    }

    fn validate_storage(&self, problems: &mut Vec<String>) {
        let db_url = self.database.url.expose_secret();
        let is_pg = db_url.starts_with("postgres://") || db_url.starts_with("postgresql://");
        let is_sqlite = db_url.starts_with("sqlite://");
        if !is_pg && !is_sqlite {
            problems.push(
                "database.url must start with postgres://, postgresql://, or sqlite://".to_owned(),
            );
        } else if is_sqlite
            && db_url
                .strip_prefix("sqlite://")
                .is_none_or(|rest| rest.trim().is_empty())
        {
            problems.push(
                "database.url with sqlite:// must specify a non-empty path or :memory:".to_owned(),
            );
        }
        if self.database.max_connections == 0 {
            problems.push("database.max_connections must be at least 1".to_owned());
        }
        if self.database.min_connections > self.database.max_connections {
            problems.push(
                "database.min_connections must not exceed database.max_connections".to_owned(),
            );
        }
        if self.database.acquire_timeout_secs == 0 {
            problems.push("database.acquire_timeout_secs must be greater than zero".to_owned());
        }

        let redis_url = self.redis.url.expose_secret();
        let is_redis = redis_url.starts_with("redis://") || redis_url.starts_with("rediss://");
        let is_memory = redis_url.starts_with("memory://");
        if !is_redis && !is_memory {
            problems.push("redis.url must start with redis://, rediss://, or memory://".to_owned());
        }
        if (is_sqlite && is_redis) || (is_pg && is_memory) {
            problems.push(
                "database.url (sqlite://) and redis.url (memory://) must be paired together, or postgres(ql):// with redis(s)://"
                    .to_owned(),
            );
        }
        if self.redis.connect_timeout_secs == 0 {
            problems.push("redis.connect_timeout_secs must be greater than zero".to_owned());
        }
        if self.workers.event_queue_capacity == 0 {
            problems.push("workers.event_queue_capacity must be at least 1".to_owned());
        }
        if self.workers.audit_outbox_batch_size == 0 {
            problems.push("workers.audit_outbox_batch_size must be at least 1".to_owned());
        }
        if self.workers.audit_outbox_poll_ms == 0 {
            problems.push("workers.audit_outbox_poll_ms must be greater than zero".to_owned());
        }
        if self.workers.gc_interval_secs == 0 {
            problems.push("workers.gc_interval_secs must be greater than zero".to_owned());
        }
        if self.workers.gc_batch_size == 0 {
            problems.push("workers.gc_batch_size must be at least 1".to_owned());
        }
        if self.redis.pool_size == 0 {
            problems.push("redis.pool_size must be at least 1".to_owned());
        }
        if self.redis.key_prefix.trim().is_empty() {
            problems.push("redis.key_prefix must not be empty".to_owned());
        }
    }

    fn validate_crypto(&self, problems: &mut Vec<String>) {
        let crypto = &self.crypto;
        if crypto.argon2_memory_kib < ARGON2_MIN_MEMORY_KIB {
            problems.push(format!(
                "crypto.argon2_memory_kib must be at least {ARGON2_MIN_MEMORY_KIB} (19 MiB)"
            ));
        }
        if crypto.argon2_iterations < ARGON2_MIN_ITERATIONS {
            problems.push(format!(
                "crypto.argon2_iterations must be at least {ARGON2_MIN_ITERATIONS}"
            ));
        }
        if crypto.argon2_parallelism == 0 {
            problems.push("crypto.argon2_parallelism must be at least 1".to_owned());
        }
        if crypto.argon2_max_concurrency == 0 {
            problems.push("crypto.argon2_max_concurrency must be at least 1".to_owned());
        }
        if argon2::Params::new(
            crypto.argon2_memory_kib,
            crypto.argon2_iterations,
            crypto.argon2_parallelism,
            None,
        )
        .is_err()
        {
            problems
                .push("crypto.argon2_* parameters are not a valid Argon2 configuration".to_owned());
        }
        if crypto.ed25519_key_id.trim().is_empty() {
            problems.push("crypto.ed25519_key_id must not be empty".to_owned());
        }
        if SigningKey::from_pkcs8_pem(crypto.normalized_ed25519_pem().expose_secret()).is_err() {
            problems.push(
                "crypto.ed25519_private_key_pem must be a valid PKCS#8 PEM Ed25519 private key"
                    .to_owned(),
            );
        }
        if crypto.retired_key_max_ttl_secs < 60 || crypto.retired_key_max_ttl_secs > 30 * 24 * 3600
        {
            problems.push(
                "crypto.retired_key_max_ttl_secs must be between 60 and 2592000 (30 days)"
                    .to_owned(),
            );
        }
        if let Err(problem) = crypto.decode_previous_ed25519_public_keys() {
            problems.push(problem);
        }
        if let Err(problem) = crypto.decode_aes_master_key() {
            problems.push(problem);
        }
        if self.is_production() {
            if crypto
                .ed25519_private_key_pem
                .expose_secret()
                .contains(KNOWN_TEST_ED25519_KEY_BODY)
            {
                problems.push(
                    "crypto.ed25519_private_key_pem is a publicly known test key and is forbidden in production"
                        .to_owned(),
                );
            }
            if crypto.aes_master_key.expose_secret().trim() == KNOWN_TEST_AES_KEY {
                problems.push(
                    "crypto.aes_master_key is a publicly known test key and is forbidden in production"
                        .to_owned(),
                );
            }
        }
    }

    fn validate_auth(&self, problems: &mut Vec<String>) {
        let auth = &self.auth;
        check_origin("auth.issuer", &auth.issuer, self.is_production(), problems);
        if auth.audience.trim().is_empty() {
            problems.push("auth.audience must not be empty".to_owned());
        }
        if auth.access_token_ttl_secs == 0 || auth.access_token_ttl_secs > MAX_ACCESS_TOKEN_TTL_SECS
        {
            problems.push(format!(
                "auth.access_token_ttl_secs must be between 1 and {MAX_ACCESS_TOKEN_TTL_SECS}"
            ));
        }
        if auth.refresh_token_ttl_secs <= auth.access_token_ttl_secs {
            problems.push(
                "auth.refresh_token_ttl_secs must exceed auth.access_token_ttl_secs".to_owned(),
            );
        }
        if auth.refresh_token_ttl_secs > MAX_LIFETIME_SECS {
            problems.push(format!(
                "auth.refresh_token_ttl_secs must not exceed {MAX_LIFETIME_SECS}"
            ));
        }
        for (name, value) in [
            (
                "auth.email_verification_ttl_secs",
                auth.email_verification_ttl_secs,
            ),
            ("auth.password_reset_ttl_secs", auth.password_reset_ttl_secs),
            ("auth.mfa_challenge_ttl_secs", auth.mfa_challenge_ttl_secs),
            ("auth.lockout_duration_secs", auth.lockout_duration_secs),
        ] {
            if value == 0 {
                problems.push(format!("{name} must be greater than zero"));
            } else if value > MAX_LIFETIME_SECS {
                problems.push(format!("{name} must not exceed {MAX_LIFETIME_SECS}"));
            }
        }
        if auth.max_failed_login_attempts == 0 {
            problems.push("auth.max_failed_login_attempts must be at least 1".to_owned());
        }
        if auth.account_deletion_grace_days == 0 {
            problems.push("auth.account_deletion_grace_days must be at least 1".to_owned());
        } else if auth.account_deletion_grace_days > MAX_DELETION_GRACE_DAYS {
            problems.push(format!(
                "auth.account_deletion_grace_days must not exceed {MAX_DELETION_GRACE_DAYS}"
            ));
        }
        match auth.ws_gateway_secret {
            Some(ref secret) if secret.expose_secret().trim().len() < 16 => {
                problems.push(
                    "auth.ws_gateway_secret must be at least 16 characters when configured"
                        .to_owned(),
                );
            }
            None if self.is_production() => problems.push(
                "auth.ws_gateway_secret is required in production: /auth/ws-ticket/verify is an \
                 internal endpoint and must authenticate the realtime gateway"
                    .to_owned(),
            ),
            _ => {}
        }
    }

    fn validate_mail(&self, problems: &mut Vec<String>) {
        let mail = &self.mail;
        if !mail.from_address.contains('@') {
            problems.push("mail.from_address must be an e-mail address".to_owned());
        }
        if mail.app_name.trim().is_empty() {
            problems.push("mail.app_name must not be empty".to_owned());
        }
        if let Some(ref support) = mail.support_email
            && !support.trim().is_empty()
            && !support.contains('@')
        {
            problems.push("mail.support_email must be a valid e-mail address".to_owned());
        }
        let locale_lc = mail.default_locale.trim().to_ascii_lowercase();
        if !matches!(locale_lc.as_str(), "en" | "tr") {
            problems.push(format!(
                "mail.default_locale '{}' is unsupported; expected 'en' or 'tr'",
                mail.default_locale
            ));
        }
        if let Some(ref dir) = mail.template_dir {
            if dir.trim().is_empty() {
                problems.push("mail.template_dir must not be empty when set".to_owned());
            } else if std::path::Path::new(dir)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                problems.push(
                    "mail.template_dir must not contain parent-directory ('..') traversal"
                        .to_owned(),
                );
            }
        }
        match mail.provider {
            MailProvider::Console => {
                if self.is_production() {
                    problems.push(
                        "mail.provider = console is forbidden in production (it logs tokens)"
                            .to_owned(),
                    );
                }
            }
            MailProvider::Smtp => {
                if mail.smtp.host.trim().is_empty() || mail.smtp.port == 0 {
                    problems.push("mail.smtp.host and mail.smtp.port are required".to_owned());
                }
                if mail.smtp.username.is_some() != mail.smtp.password.is_some() {
                    problems.push(
                        "mail.smtp.username and mail.smtp.password must be set together".to_owned(),
                    );
                }
                if self.is_production() && mail.smtp.tls == SmtpTls::None {
                    problems.push(
                        "mail.smtp.tls = none is forbidden in production; configure 'starttls' or 'tls'"
                            .to_owned(),
                    );
                }
            }
            MailProvider::Resend => {
                if mail
                    .resend
                    .api_key
                    .as_ref()
                    .is_none_or(|k| k.expose_secret().trim().is_empty())
                {
                    problems
                        .push("mail.resend.api_key is required when provider = resend".to_owned());
                }
                check_http_url(
                    "mail.resend.api_url",
                    &mail.resend.api_url,
                    self.is_production(),
                    problems,
                );
            }
            MailProvider::Ses => {
                problems.push(
                    "mail.provider = ses is not yet implemented; select 'smtp', 'resend', or 'console' (development only)"
                        .to_owned(),
                );
            }
        }
    }

    fn validate_integrations(&self, problems: &mut Vec<String>) {
        if self.hibp.enabled {
            check_http_url(
                "hibp.api_url",
                &self.hibp.api_url,
                self.is_production(),
                problems,
            );
            if self.hibp.timeout_secs == 0 {
                problems.push("hibp.timeout_secs must be greater than zero".to_owned());
            }
        } else if self.is_production() {
            problems.push(
                "hibp.enabled must be true in production (NIST SP 800-63B breached-password screening)"
                    .to_owned(),
            );
        }

        let rl = &self.rate_limit;
        if rl.enabled {
            if rl.window_secs == 0 {
                problems.push("rate_limit.window_secs must be greater than zero".to_owned());
            }
            for (name, value) in [
                ("rate_limit.global_max_requests", rl.global_max_requests),
                ("rate_limit.login_max_requests", rl.login_max_requests),
                ("rate_limit.register_max_requests", rl.register_max_requests),
                (
                    "rate_limit.forgot_password_max_requests",
                    rl.forgot_password_max_requests,
                ),
                ("rate_limit.mfa_max_requests", rl.mfa_max_requests),
                (
                    "rate_limit.password_change_max_requests",
                    rl.password_change_max_requests,
                ),
                (
                    "rate_limit.password_reset_max_requests",
                    rl.password_reset_max_requests,
                ),
            ] {
                if value == 0 {
                    problems.push(format!("{name} must be greater than zero"));
                }
            }
        } else if self.is_production() {
            problems.push("rate_limit.enabled must be true in production".to_owned());
        }
    }

    fn validate_oauth(&self, problems: &mut Vec<String>) {
        if self.oauth.google.enabled {
            if self
                .oauth
                .google
                .client_id
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                problems.push(
                    "oauth.google.client_id must not be empty when google oauth is enabled"
                        .to_owned(),
                );
            }
            if self
                .oauth
                .google
                .client_secret
                .as_ref()
                .is_none_or(|s| s.expose_secret().trim().is_empty())
            {
                problems.push(
                    "oauth.google.client_secret must not be empty when google oauth is enabled"
                        .to_owned(),
                );
            }
            match self.oauth.google.redirect_uri.as_deref() {
                Some(uri) if !uri.trim().is_empty() => {
                    check_http_url(
                        "oauth.google.redirect_uri",
                        uri,
                        self.is_production(),
                        problems,
                    );
                }
                _ => {
                    problems.push(
                        "oauth.google.redirect_uri must not be empty when google oauth is enabled"
                            .to_owned(),
                    );
                }
            }
        }
        if self.oauth.github.enabled {
            if self
                .oauth
                .github
                .client_id
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                problems.push(
                    "oauth.github.client_id must not be empty when github oauth is enabled"
                        .to_owned(),
                );
            }
            if self
                .oauth
                .github
                .client_secret
                .as_ref()
                .is_none_or(|s| s.expose_secret().trim().is_empty())
            {
                problems.push(
                    "oauth.github.client_secret must not be empty when github oauth is enabled"
                        .to_owned(),
                );
            }
            match self.oauth.github.redirect_uri.as_deref() {
                Some(uri) if !uri.trim().is_empty() => {
                    check_http_url(
                        "oauth.github.redirect_uri",
                        uri,
                        self.is_production(),
                        problems,
                    );
                }
                _ => {
                    problems.push(
                        "oauth.github.redirect_uri must not be empty when github oauth is enabled"
                            .to_owned(),
                    );
                }
            }
        }
        if self.oauth.apple.enabled {
            let apple = &self.oauth.apple;
            if apple.client_id.as_deref().unwrap_or("").trim().is_empty() {
                problems.push(
                    "oauth.apple.client_id must not be empty when apple oauth is enabled"
                        .to_owned(),
                );
            }
            if apple.team_id.as_deref().unwrap_or("").trim().is_empty() {
                problems.push(
                    "oauth.apple.team_id must not be empty when apple oauth is enabled".to_owned(),
                );
            }
            if apple.key_id.as_deref().unwrap_or("").trim().is_empty() {
                problems.push(
                    "oauth.apple.key_id must not be empty when apple oauth is enabled".to_owned(),
                );
            }
            match apple.normalized_private_key_pem() {
                Some(pem) if !pem.expose_secret().trim().is_empty() => {
                    if let Err(e) =
                        crate::adapters::outbound::oauth::apple::validate_apple_private_key_pem(
                            pem.expose_secret(),
                        )
                    {
                        problems.push(format!(
                            "oauth.apple.private_key_pem must be a valid PKCS#8 P-256 private key ({e})"
                        ));
                    }
                }
                _ => {
                    problems.push(
                        "oauth.apple.private_key_pem must not be empty when apple oauth is enabled"
                            .to_owned(),
                    );
                }
            }
            match apple.redirect_uri.as_deref() {
                Some(uri) if !uri.trim().is_empty() => {
                    check_http_url(
                        "oauth.apple.redirect_uri",
                        uri,
                        self.is_production(),
                        problems,
                    );
                }
                _ => {
                    problems.push(
                        "oauth.apple.redirect_uri must not be empty when apple oauth is enabled"
                            .to_owned(),
                    );
                }
            }
        }
    }

    fn validate_webauthn(&self, problems: &mut Vec<String>) {
        let rp_id = self.webauthn.rp_id.trim();
        if rp_id.is_empty() {
            problems.push("webauthn.rp_id must not be empty".to_owned());
        }
        let origins = self.webauthn.effective_origins();
        if origins.is_empty() {
            problems.push(
                "webauthn.allowed_origins or webauthn.rp_origin must specify at least one origin"
                    .to_owned(),
            );
            return;
        }
        let field_name = if self.webauthn.allowed_origins.is_empty() {
            "webauthn.rp_origin"
        } else {
            "webauthn.allowed_origins"
        };
        let rp_id_lc = rp_id.to_ascii_lowercase();
        let suffix = format!(".{rp_id_lc}");
        for origin in origins {
            check_origin(field_name, origin, self.is_production(), problems);
            if !rp_id_lc.is_empty()
                && let Ok(parsed) = url::Url::parse(origin)
                && let Some(host) = parsed.host_str()
            {
                let host_lc = host.to_ascii_lowercase();
                if host_lc != rp_id_lc && !host_lc.ends_with(&suffix) {
                    problems.push(format!(
                        "{field_name} origin '{origin}' host '{host}' is not consistent with webauthn.rp_id '{rp_id}'"
                    ));
                }
            }
        }
    }

    /// Parsed address of the dedicated metrics listener, if configured.
    #[must_use]
    pub fn metrics_socket_addr(&self) -> Option<SocketAddr> {
        self.server
            .metrics_addr
            .as_deref()
            .and_then(|a| a.parse().ok())
    }

    /// Socket address the HTTP server binds to.
    ///
    /// # Errors
    ///
    /// Returns an error message when `server.host` is not a valid IP address.
    pub fn socket_addr(&self) -> Result<SocketAddr, String> {
        IpAddr::from_str(&self.server.host)
            .map(|ip| SocketAddr::new(ip, self.server.port))
            .map_err(|_| "server.host must be a valid IP address".to_owned())
    }
}

impl ServerSettings {
    /// Per-request timeout as a [`Duration`].
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    /// Graceful shutdown grace period as a [`Duration`].
    #[must_use]
    pub const fn shutdown_grace(&self) -> Duration {
        Duration::from_secs(self.shutdown_grace_secs)
    }

    /// Parses configured `trusted_proxy_cidrs` into [`IpNetwork`] values.
    #[must_use]
    pub fn parsed_trusted_proxy_cidrs(&self) -> Vec<IpNetwork> {
        self.trusted_proxy_cidrs
            .iter()
            .filter_map(|s| s.parse::<IpNetwork>().ok())
            .collect()
    }

    /// Returns whether OpenAPI / Scalar documentation routes should be mounted.
    #[must_use]
    pub const fn should_expose_docs(&self) -> bool {
        match self.expose_docs {
            Some(v) => v,
            None => !matches!(self.environment, AppEnvironment::Production),
        }
    }
}

/// Deserializes `crypto.previous_ed25519_public_keys` from either:
/// - a TOML sequence of `{ kid, public_key_pem }` tables,
/// - a JSON array string `[{"kid":"...","public_key_pem":"..."}]`, or
/// - a comma-separated string of `kid=pem_or_base64` pairs.
fn deserialize_previous_ed25519_keys<'de, D>(
    deserializer: D,
) -> Result<Vec<PreviousEd25519PublicKey>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct PrevKeysVisitor;

    impl<'de> serde::de::Visitor<'de> for PrevKeysVisitor {
        type Value = Vec<PreviousEd25519PublicKey>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(
                "a sequence of { kid, public_key_pem } objects, a JSON array string, or comma-separated kid=key pairs",
            )
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(Vec::new());
            }
            if trimmed.starts_with('[') {
                return serde_json::from_str::<Vec<PreviousEd25519PublicKey>>(trimmed)
                    .map_err(E::custom);
            }
            let mut items = Vec::new();
            for (idx, entry) in trimmed.split(',').enumerate() {
                let entry = entry.trim();
                if entry.is_empty() {
                    continue;
                }
                let Some((kid, key)) = entry.split_once('=') else {
                    return Err(E::custom(format!(
                        "invalid previous_ed25519_public_keys entry at index {idx}: expected 'kid=key' or JSON array"
                    )));
                };
                items.push(PreviousEd25519PublicKey {
                    kid: kid.trim().to_owned(),
                    public_key_pem: key.trim().to_owned(),
                    expires_at: None,
                });
            }
            Ok(items)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element::<PreviousEd25519PublicKey>()? {
                items.push(item);
            }
            Ok(items)
        }
    }

    deserializer.deserialize_any(PrevKeysVisitor)
}

/// Deserializes either a sequence of strings or one comma-separated string.
///
/// Environment variables are always strings, while TOML files use arrays. This
/// keeps list parsing explicit instead of relying on the `config` crate's
/// `try_parsing`, which would also coerce numeric-looking secrets.
fn deserialize_string_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ListVisitor;

    impl<'de> serde::de::Visitor<'de> for ListVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a list of strings or a comma-separated string")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect())
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                items.push(item);
            }
            Ok(items)
        }
    }

    deserializer.deserialize_any(ListVisitor)
}

/// Copies each alias onto its canonical variable unless that is already set.
fn apply_aliases(mut env: HashMap<String, String>) -> HashMap<String, String> {
    for (alias, canonical) in ENV_ALIASES {
        if !env.contains_key(*canonical)
            && let Some(value) = env.get(*alias).cloned()
        {
            env.insert((*canonical).to_owned(), value);
        }
    }
    env
}

/// Validates that `value` is an `http(s)://host[:port]` origin without path, query, or userinfo.
fn check_origin(name: &str, value: &str, require_https: bool, problems: &mut Vec<String>) {
    let Ok(uri) = value.parse::<http::Uri>() else {
        problems.push(format!("{name} must be a valid URL"));
        return;
    };
    let scheme = uri.scheme_str();
    let Some(authority) = uri.authority() else {
        problems.push(format!("{name} must be an http(s) URL with a host"));
        return;
    };
    if !matches!(scheme, Some("http" | "https")) {
        problems.push(format!("{name} must be an http(s) URL with a host"));
        return;
    }
    if authority.as_str().contains('@') {
        problems.push(format!("{name} must not contain userinfo credentials"));
        return;
    }
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
        problems.push(format!(
            "{name} must be a bare origin (scheme://host[:port]) without path or query"
        ));
        return;
    }
    if require_https && scheme != Some("https") {
        problems.push(format!("{name} must use https in production"));
    }
}

/// Validates that `value` is an absolute `http(s)` URL (enforcing `https` when `require_https` is true).
fn check_http_url(name: &str, value: &str, require_https: bool, problems: &mut Vec<String>) {
    match value.parse::<http::Uri>() {
        Ok(uri)
            if matches!(uri.scheme_str(), Some("http" | "https")) && uri.authority().is_some() =>
        {
            if require_https && uri.scheme_str() != Some("https") {
                problems.push(format!("{name} must use https in production"));
            }
        }
        _ => problems.push(format!("{name} must be an absolute http(s) URL")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    // Throwaway key pair generated solely for tests; never used anywhere else.
    const TEST_PEM: &str = "-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEIFSBy32VLsvjiPTGXm9ph2VZP5r6FjDhPLO303Qtn3P7\\n-----END PRIVATE KEY-----";
    const TEST_AES: &str = "EoX9enVeNrsuJbH6JMOBqg7qEq9/41ceeI0Q6S4lyAA=";

    fn base_env() -> HashMap<String, String> {
        HashMap::from([
            (
                "DATABASE_URL".to_owned(),
                "postgres://u:p@localhost:5432/db".to_owned(),
            ),
            ("REDIS_URL".to_owned(), "redis://localhost:6379".to_owned()),
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                TEST_PEM.to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                TEST_AES.to_owned(),
            ),
        ])
    }

    fn production_env() -> HashMap<String, String> {
        let mut env = base_env();
        env.extend([
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                "-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEIGmqS8Rrsu1ezj6/r3jUR68wWBl0WT1xiexK/QbsuPjc\\n-----END PRIVATE KEY-----".to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                "HuMTHVAWMNzc/x36rXRpA73/uCnapkiU78sPinUPZz4=".to_owned(),
            ),
            (
                "KORGAN__SERVER__METRICS_ADDR".to_owned(),
                "127.0.0.1:9100".to_owned(),
            ),
            (
                "KORGAN__AUTH__WS_GATEWAY_SECRET".to_owned(),
                "production-gateway-secret-0123".to_owned(),
            ),
            (
                "KORGAN__SERVER__ENVIRONMENT".to_owned(),
                "production".to_owned(),
            ),
            (
                "KORGAN__SERVER__PUBLIC_BASE_URL".to_owned(),
                "https://iam.example.com".to_owned(),
            ),
            (
                "KORGAN__SERVER__CORS_ALLOWED_ORIGINS".to_owned(),
                "https://app.example.com".to_owned(),
            ),
            (
                "KORGAN__AUTH__ISSUER".to_owned(),
                "https://iam.example.com".to_owned(),
            ),
            (
                "KORGAN__WEBAUTHN__RP_ID".to_owned(),
                "iam.example.com".to_owned(),
            ),
            (
                "KORGAN__WEBAUTHN__RP_ORIGIN".to_owned(),
                "https://iam.example.com".to_owned(),
            ),
            ("MAIL_PROVIDER".to_owned(), "smtp".to_owned()),
            (
                "KORGAN__MAIL__SMTP__TLS".to_owned(),
                "starttls".to_owned(),
            ),
        ]);
        env
    }

    fn problems_of(result: Result<Settings, ConfigError>) -> Vec<String> {
        match result {
            Err(ConfigError::Invalid(p)) => p,
            _ => Vec::new(),
        }
    }

    #[test]
    fn loads_defaults_with_required_secrets() -> TestResult {
        let settings = Settings::load_from_env(base_env())?;
        assert_eq!(settings.server.port, 8080);
        assert_eq!(settings.auth.token_delivery_mode, TokenDeliveryMode::Dual);
        assert_eq!(settings.mail.provider, MailProvider::Console);
        assert_eq!(settings.crypto.argon2_memory_kib, 19_456);
        assert!(!settings.is_production());
        Ok(())
    }

    #[test]
    fn missing_secrets_are_rejected() {
        assert!(matches!(
            Settings::load_from_env(HashMap::new()),
            Err(ConfigError::Load(_))
        ));
    }

    #[test]
    fn spec_aliases_and_generic_overrides_apply() -> TestResult {
        let mut env = base_env();
        env.extend([
            ("TOKEN_DELIVERY_MODE".to_owned(), "cookie_only".to_owned()),
            ("HIBP_ENABLED".to_owned(), "false".to_owned()),
            ("KORGAN__SERVER__PORT".to_owned(), "9090".to_owned()),
        ]);
        let settings = Settings::load_from_env(env)?;
        assert_eq!(
            settings.auth.token_delivery_mode,
            TokenDeliveryMode::CookieOnly
        );
        assert!(!settings.hibp.enabled);
        assert_eq!(settings.server.port, 9090);
        Ok(())
    }

    #[test]
    fn canonical_variable_wins_over_alias() -> TestResult {
        let mut env = base_env();
        env.extend([
            ("TOKEN_DELIVERY_MODE".to_owned(), "cookie_only".to_owned()),
            (
                "KORGAN__AUTH__TOKEN_DELIVERY_MODE".to_owned(),
                "header_only".to_owned(),
            ),
        ]);
        let settings = Settings::load_from_env(env)?;
        assert_eq!(
            settings.auth.token_delivery_mode,
            TokenDeliveryMode::HeaderOnly
        );
        Ok(())
    }

    #[test]
    fn cors_origins_parse_as_comma_separated_list() -> TestResult {
        let mut env = base_env();
        env.insert(
            "KORGAN__SERVER__CORS_ALLOWED_ORIGINS".to_owned(),
            "http://localhost:3000,https://app.example.com".to_owned(),
        );
        let settings = Settings::load_from_env(env)?;
        assert_eq!(settings.server.cors_allowed_origins.len(), 2);
        Ok(())
    }

    #[test]
    fn numeric_looking_secrets_are_not_mangled() -> TestResult {
        let mut env = base_env();
        env.extend([
            ("MAIL_PROVIDER".to_owned(), "smtp".to_owned()),
            (
                "KORGAN__MAIL__SMTP__USERNAME".to_owned(),
                "mailer".to_owned(),
            ),
            ("KORGAN__MAIL__SMTP__PASSWORD".to_owned(), "007".to_owned()),
        ]);
        let settings = Settings::load_from_env(env)?;
        let password = settings
            .mail
            .smtp
            .password
            .as_ref()
            .map(|p| p.expose_secret().to_owned());
        assert_eq!(password.as_deref(), Some("007"));
        Ok(())
    }

    #[test]
    fn weak_argon2_parameters_are_rejected() {
        let mut env = base_env();
        env.extend([
            (
                "KORGAN__CRYPTO__ARGON2_MEMORY_KIB".to_owned(),
                "4096".to_owned(),
            ),
            (
                "KORGAN__CRYPTO__ARGON2_ITERATIONS".to_owned(),
                "1".to_owned(),
            ),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("argon2_memory_kib")));
        assert!(problems.iter().any(|p| p.contains("argon2_iterations")));
    }

    #[test]
    fn invalid_key_material_is_rejected() {
        let mut env = base_env();
        env.extend([
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                "not a pem".to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                "c2hvcnQ=".to_owned(),
            ),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("ed25519_private_key_pem"))
        );
        assert!(problems.iter().any(|p| p.contains("aes_master_key")));
    }

    #[test]
    fn production_rejects_console_mail_and_disabled_hibp() {
        let mut env = production_env();
        env.extend([
            ("MAIL_PROVIDER".to_owned(), "console".to_owned()),
            ("HIBP_ENABLED".to_owned(), "false".to_owned()),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("mail.provider")));
        assert!(problems.iter().any(|p| p.contains("hibp.enabled")));
    }

    #[test]
    fn production_rejects_publicly_known_test_keys() {
        let mut env = production_env();
        env.extend([
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                TEST_PEM.to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                TEST_AES.to_owned(),
            ),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("ed25519_private_key_pem") && p.contains("test key"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("aes_master_key") && p.contains("test key"))
        );
    }

    #[test]
    fn production_requires_dedicated_metrics_listener() {
        let mut env = production_env();
        env.remove("KORGAN__SERVER__METRICS_ADDR");
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("metrics_addr")));
    }

    #[test]
    fn production_requires_https() {
        let mut env = production_env();
        env.insert(
            "KORGAN__SERVER__PUBLIC_BASE_URL".to_owned(),
            "http://iam.example.com".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("public_base_url")));
    }

    #[test]
    fn lifetimes_that_could_overflow_calendar_arithmetic_are_rejected() {
        for (key, value) in [
            ("KORGAN__AUTH__ACCOUNT_DELETION_GRACE_DAYS", "4294967295"),
            (
                "KORGAN__AUTH__REFRESH_TOKEN_TTL_SECS",
                "18446744073709551615",
            ),
            (
                "KORGAN__AUTH__LOCKOUT_DURATION_SECS",
                "18446744073709551615",
            ),
            (
                "KORGAN__AUTH__PASSWORD_RESET_TTL_SECS",
                "18446744073709551615",
            ),
            (
                "KORGAN__SERVER__SHUTDOWN_GRACE_SECS",
                "18446744073709551615",
            ),
            (
                "KORGAN__SERVER__REQUEST_TIMEOUT_SECS",
                "18446744073709551615",
            ),
        ] {
            let mut env = base_env();
            env.insert(key.to_owned(), value.to_owned());
            let problems = problems_of(Settings::load_from_env(env));
            assert!(
                problems.iter().any(|p| p.contains("must not exceed")),
                "{key}={value} must be rejected, got {problems:?}"
            );
        }
    }

    #[test]
    fn zero_concurrency_cap_is_rejected_and_default_is_generous() -> TestResult {
        let mut env = base_env();
        env.insert(
            "KORGAN__SERVER__MAX_CONCURRENT_REQUESTS".to_owned(),
            "0".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(env));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("max_concurrent_requests"))
        );

        let settings = Settings::load_from_env(base_env())?;
        assert_eq!(settings.server.max_concurrent_requests, 4096);
        Ok(())
    }

    #[test]
    fn production_requires_a_ws_gateway_secret() {
        let mut env = production_env();
        env.remove("KORGAN__AUTH__WS_GATEWAY_SECRET");
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("ws_gateway_secret")));

        let mut short = production_env();
        short.insert(
            "KORGAN__AUTH__WS_GATEWAY_SECRET".to_owned(),
            "short".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(short));
        assert!(problems.iter().any(|p| p.contains("at least 16")));
    }

    #[test]
    fn valid_production_configuration_is_accepted() -> TestResult {
        let settings = Settings::load_from_env(production_env())?;
        assert!(settings.is_production());
        Ok(())
    }

    #[test]
    fn wildcard_cors_is_rejected() {
        let mut env = base_env();
        env.insert(
            "KORGAN__SERVER__CORS_ALLOWED_ORIGINS".to_owned(),
            "*".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("cors_allowed_origins")));
    }

    #[test]
    fn smtp_requires_complete_credentials() {
        let mut env = base_env();
        env.extend([
            ("MAIL_PROVIDER".to_owned(), "smtp".to_owned()),
            (
                "KORGAN__MAIL__SMTP__USERNAME".to_owned(),
                "only-user".to_owned(),
            ),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("mail.smtp.username")));
    }

    #[test]
    fn debug_output_never_contains_secrets() -> TestResult {
        let settings = Settings::load_from_env(base_env())?;
        let rendered = format!("{settings:?}");
        assert!(!rendered.contains("u:p@localhost"));
        assert!(!rendered.contains(TEST_AES));
        assert!(!rendered.contains("MC4CAQAwBQYDK2VwBCIE"));
        Ok(())
    }

    #[test]
    fn socket_addr_is_derived_from_host_and_port() -> TestResult {
        let settings = Settings::load_from_env(base_env())?;
        assert_eq!(settings.socket_addr()?, "0.0.0.0:8080".parse()?);
        Ok(())
    }

    #[test]
    fn worker_defaults_match_previous_hardcoded_values() -> Result<(), ConfigError> {
        let settings = Settings::load_from_env(base_env())?;
        assert_eq!(settings.workers.event_queue_capacity, 1024);
        assert_eq!(settings.workers.gc_interval(), Duration::from_secs(3_600));
        assert_eq!(settings.workers.gc_batch_size, 500);
        assert_eq!(
            settings.workers.unverified_retention(),
            Duration::from_secs(7 * 24 * 3_600)
        );
        assert_eq!(settings.workers.shutdown_drain(), Duration::from_secs(10));
        assert_eq!(settings.database.statement_timeout_secs, 15);
        Ok(())
    }

    #[test]
    fn worker_settings_are_overridable_and_validated() -> Result<(), ConfigError> {
        let mut env = base_env();
        env.insert(
            "KORGAN__WORKERS__EVENT_QUEUE_CAPACITY".to_owned(),
            "4096".to_owned(),
        );
        let settings = Settings::load_from_env(env)?;
        assert_eq!(settings.workers.event_queue_capacity, 4096);

        let mut env = base_env();
        env.insert(
            "KORGAN__WORKERS__EVENT_QUEUE_CAPACITY".to_owned(),
            "0".to_owned(),
        );
        env.insert(
            "KORGAN__WORKERS__GC_INTERVAL_SECS".to_owned(),
            "0".to_owned(),
        );
        let Err(ConfigError::Invalid(problems)) = Settings::load_from_env(env) else {
            return Err(ConfigError::Invalid(vec![
                "expected validation failure".to_owned(),
            ]));
        };
        assert!(
            problems
                .iter()
                .any(|p| p.contains("workers.event_queue_capacity"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("workers.gc_interval_secs"))
        );
        Ok(())
    }

    #[test]
    fn sqlite_and_memory_urls_are_accepted() -> TestResult {
        let mut env = base_env();
        env.insert(
            "DATABASE_URL".to_owned(),
            "sqlite:///tmp/korgan.db".to_owned(),
        );
        env.insert("REDIS_URL".to_owned(), "memory://in-process".to_owned());
        let settings = Settings::load_from_env(env)?;
        assert_eq!(
            settings.database.url.expose_secret(),
            "sqlite:///tmp/korgan.db"
        );
        assert_eq!(settings.redis.url.expose_secret(), "memory://in-process");
        Ok(())
    }

    #[test]
    fn mismatched_storage_backends_and_empty_sqlite_are_rejected() {
        let mut env_sqlite_redis = base_env();
        env_sqlite_redis.insert(
            "DATABASE_URL".to_owned(),
            "sqlite:///tmp/korgan.db".to_owned(),
        );
        let p1 = problems_of(Settings::load_from_env(env_sqlite_redis));
        assert!(p1.iter().any(|p| p.contains("must be paired together")));

        let mut env_pg_mem = base_env();
        env_pg_mem.insert("REDIS_URL".to_owned(), "memory://in-process".to_owned());
        let p2 = problems_of(Settings::load_from_env(env_pg_mem));
        assert!(p2.iter().any(|p| p.contains("must be paired together")));

        let mut env_empty_sqlite = base_env();
        env_empty_sqlite.insert("DATABASE_URL".to_owned(), "sqlite://   ".to_owned());
        env_empty_sqlite.insert("REDIS_URL".to_owned(), "memory://in-process".to_owned());
        let p3 = problems_of(Settings::load_from_env(env_empty_sqlite));
        assert!(p3.iter().any(|p| p.contains("non-empty path")));
    }
}
