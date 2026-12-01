//! Sign in with Apple (`OAuth2` / `OpenID` Connect) outbound adapter.
//!
//! Implements Apple's required authentication protocol:
//! - Authorization URL with `response_mode=form_post` and RFC 7636 PKCE (`S256`).
//! - Dynamic ES256 (P-256) `client_secret` JWT signed with the Apple `.p8` PKCS#8 private key.
//! - `id_token` RS256 signature verification against Apple's JWKS (`https://appleid.apple.com/auth/keys`)
//!   with in-memory caching and automatic refresh on `kid` rotation.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, RSA_PKCS1_2048_8192_SHA256,
    RsaPublicKeyComponents,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::adapters::outbound::http_client::{
    MAX_OUTBOUND_RESPONSE_BYTES, create_hardened_client, is_https_url, read_response_body_limited,
    sanitize_upstream_error_body,
};
use crate::domain::entities::OAuthProvider;
use crate::domain::value_objects::EmailAddress;
use crate::ports::errors::PortError;
use crate::ports::services::{OAuthProfile, OAuthProviderPort};

const APPLE_AUTH_URL: &str = "https://appleid.apple.com/auth/authorize";
const APPLE_TOKEN_URL: &str = "https://appleid.apple.com/auth/token";
const APPLE_JWKS_URL: &str = "https://appleid.apple.com/auth/keys";
const APPLE_ISSUER: &str = "https://appleid.apple.com";
/// Client secret JWT lifetime in seconds (Apple allows up to 6 months; keep short-lived).
const CLIENT_SECRET_TTL_SECS: i64 = 300;
/// In-memory Apple JWKS cache duration.
const JWKS_CACHE_TTL: Duration = Duration::from_secs(3_600);
/// Minimum cooldown between forced JWKS refreshes on unknown `kid` to prevent outbound DoS.
const JWKS_MIN_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Deserialize)]
struct AppleJwksResponse {
    keys: Vec<AppleJwk>,
}

#[derive(Debug, Clone, Deserialize)]
struct AppleJwk {
    kty: String,
    kid: String,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    n: String,
    e: String,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    fetched_at: Instant,
    keys: Vec<AppleJwk>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct AppleTokenResponse {
    id_token: String,
}

#[derive(Serialize)]
struct AppleClientSecretHeader<'a> {
    alg: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct AppleClientSecretClaims<'a> {
    iss: &'a str,
    iat: i64,
    exp: i64,
    aud: &'static str,
    sub: &'a str,
}

#[derive(Deserialize)]
struct AppleIdTokenHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct AppleIdTokenClaims {
    iss: String,
    sub: String,
    #[serde(deserialize_with = "deserialize_string_or_vec")]
    aud: Vec<String>,
    exp: i64,
    iat: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_bool_or_string")]
    email_verified: bool,
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StrOrVec;

    impl<'de> serde::de::Visitor<'de> for StrOrVec {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a string or an array of strings")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(vec![v.to_owned()])
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(vec![v])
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

    deserializer.deserialize_any(StrOrVec)
}

fn deserialize_bool_or_string<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoolOrStr;

    impl<'de> serde::de::Visitor<'de> for BoolOrStr {
        type Value = bool;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a boolean, null, or \"true\"/\"false\" string")
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(v)
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(v.eq_ignore_ascii_case("true"))
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(false)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(false)
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_any(BoolOrStr)
        }
    }

    deserializer.deserialize_any(BoolOrStr)
}

/// Outbound adapter for Sign in with Apple.
#[derive(Clone)]
pub struct AppleOAuthAdapter {
    client: reqwest::Client,
    client_id: String,
    team_id: String,
    key_id: String,
    key_pair: Arc<EcdsaKeyPair>,
    rng: SystemRandom,
    redirect_uri: String,
    auth_url: String,
    token_url: String,
    jwks_url: String,
    jwks_cache: Arc<RwLock<Option<CachedJwks>>>,
    /// Serialises refreshes and remembers when the last fetch *attempt* started (successful
    /// or not), so a failing JWKS endpoint is not hammered by every unknown-`kid` request.
    jwks_refresh_lock: Arc<Mutex<Option<Instant>>>,
}

impl std::fmt::Debug for AppleOAuthAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppleOAuthAdapter")
            .field("client_id", &self.client_id)
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

/// Decodes a PEM-encoded PKCS#8 private key into raw DER bytes, zeroized on drop.
fn decode_pkcs8_pem(pem: &str) -> Result<Zeroizing<Vec<u8>>, PortError> {
    let normalized = Zeroizing::new(pem.replace("\\n", "\n"));
    let mut b64 = Zeroizing::new(String::new());
    let mut inside = false;
    for line in normalized.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN PRIVATE KEY-----" {
            inside = true;
            continue;
        }
        if trimmed == "-----END PRIVATE KEY-----" {
            break;
        }
        if inside {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err(PortError::crypto(
            "Apple P-256 private_key_pem is missing PKCS#8 PEM markers",
        ));
    }
    let der = BASE64_STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| PortError::crypto(format!("invalid Apple PKCS#8 PEM base64: {e}")))?;
    Ok(Zeroizing::new(der))
}

/// Validates that `pem` is a syntactically and cryptographically valid PKCS#8 P-256 private key.
///
/// # Errors
///
/// Returns [`PortError`] if PEM markers, Base64, or P-256 PKCS#8 structure are invalid.
pub fn validate_apple_private_key_pem(pem: &str) -> Result<(), PortError> {
    let der = decode_pkcs8_pem(pem)?;
    let rng = SystemRandom::new();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_slice(), &rng)
        .map(|_| ())
        .map_err(|e| {
            PortError::crypto(format!(
                "failed to parse Apple ES256 (P-256) PKCS#8 private key: {e}"
            ))
        })
}

impl AppleOAuthAdapter {
    /// Creates a new [`AppleOAuthAdapter`] targeting Apple's production endpoints.
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if the P-256 PKCS#8 private key cannot be parsed or
    /// the hardened HTTP client cannot be constructed.
    pub fn new(
        client_id: impl Into<String>,
        team_id: impl Into<String>,
        key_id: impl Into<String>,
        private_key_pem: &SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, PortError> {
        Self::with_endpoints(
            client_id,
            team_id,
            key_id,
            private_key_pem,
            redirect_uri,
            APPLE_AUTH_URL,
            APPLE_TOKEN_URL,
            APPLE_JWKS_URL,
        )
    }

    /// Creates an [`AppleOAuthAdapter`] with custom endpoints (for integration testing).
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if the P-256 PKCS#8 private key is invalid or the
    /// hardened HTTP client cannot be constructed.
    #[allow(clippy::too_many_arguments)]
    pub fn with_endpoints(
        client_id: impl Into<String>,
        team_id: impl Into<String>,
        key_id: impl Into<String>,
        private_key_pem: &SecretString,
        redirect_uri: impl Into<String>,
        auth_url: impl Into<String>,
        token_url: impl Into<String>,
        jwks_url: impl Into<String>,
    ) -> Result<Self, PortError> {
        let der = decode_pkcs8_pem(private_key_pem.expose_secret())?;
        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_slice(), &rng)
                .map_err(|e| {
                    PortError::crypto(format!(
                        "failed to parse Apple ES256 (P-256) PKCS#8 private key: {e}"
                    ))
                })?;

        let token_url_str = token_url.into();
        let jwks_url_str = jwks_url.into();
        let allow_http = !is_https_url(&token_url_str) || !is_https_url(&jwks_url_str);
        let client = create_hardened_client("apple", allow_http)?;

        Ok(Self {
            client,
            client_id: client_id.into(),
            team_id: team_id.into(),
            key_id: key_id.into(),
            key_pair: Arc::new(key_pair),
            rng,
            redirect_uri: redirect_uri.into(),
            auth_url: auth_url.into(),
            token_url: token_url_str,
            jwks_url: jwks_url_str,
            jwks_cache: Arc::new(RwLock::new(None)),
            jwks_refresh_lock: Arc::new(Mutex::new(None)),
        })
    }

    /// Generates a short-lived ES256-signed Apple `client_secret` JWT.
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if serialization or ECDSA P-256 signing fails.
    pub fn generate_client_secret(&self) -> Result<Zeroizing<String>, PortError> {
        let now = Utc::now().timestamp();
        let header = AppleClientSecretHeader {
            alg: "ES256",
            kid: &self.key_id,
        };
        let claims = AppleClientSecretClaims {
            iss: &self.team_id,
            iat: now,
            exp: now.saturating_add(CLIENT_SECRET_TTL_SECS),
            aud: APPLE_ISSUER,
            sub: &self.client_id,
        };

        let header_json = serde_json::to_vec(&header)
            .map_err(|e| PortError::crypto(format!("failed to serialize Apple JWT header: {e}")))?;
        let claims_json = serde_json::to_vec(&claims)
            .map_err(|e| PortError::crypto(format!("failed to serialize Apple JWT claims: {e}")))?;

        let header_b64 = BASE64_URL_SAFE_NO_PAD.encode(header_json);
        let claims_b64 = BASE64_URL_SAFE_NO_PAD.encode(claims_json);
        let signing_input = format!("{header_b64}.{claims_b64}");

        let sig = self
            .key_pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|e| PortError::crypto(format!("failed to sign Apple client_secret: {e}")))?;
        let sig_b64 = BASE64_URL_SAFE_NO_PAD.encode(sig.as_ref());

        Ok(Zeroizing::new(format!("{signing_input}.{sig_b64}")))
    }

    async fn fetch_jwks(&self) -> Result<Vec<AppleJwk>, PortError> {
        let res = self.client.get(&self.jwks_url).send().await.map_err(|e| {
            PortError::external_service(
                "apple",
                format!("JWKS fetch failed: {e}"),
                Some(Box::new(e)),
            )
        })?;

        let status = res.status();
        let body_bytes =
            read_response_body_limited("apple", res, MAX_OUTBOUND_RESPONSE_BYTES).await?;

        if !status.is_success() {
            let err_snippet = sanitize_upstream_error_body(&body_bytes);
            return Err(PortError::external_service(
                "apple",
                format!("JWKS endpoint returned error status {status}: {err_snippet}"),
                None,
            ));
        }

        let jwks: AppleJwksResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
            PortError::external_service(
                "apple",
                format!("failed to parse Apple JWKS response: {e}"),
                Some(Box::new(e)),
            )
        })?;

        let mut cache = self.jwks_cache.write().await;
        *cache = Some(CachedJwks {
            fetched_at: Instant::now(),
            keys: jwks.keys.clone(),
        });
        Ok(jwks.keys)
    }

    async fn find_jwk(&self, kid: &str) -> Result<AppleJwk, PortError> {
        {
            let cache = self.jwks_cache.read().await;
            if let Some(cached) = cache.as_ref()
                && cached.fetched_at.elapsed() < JWKS_CACHE_TTL
                && let Some(key) = cached.keys.iter().find(|k| k.kid == kid)
            {
                return Ok(key.clone());
            }
        }

        // Single-flight refresh lock + minimum cooldown to prevent thundering herd
        // and unknown-kid outbound amplification attacks against Apple's JWKS endpoint.
        let mut last_attempt = self.jwks_refresh_lock.lock().await;
        {
            let cache = self.jwks_cache.read().await;
            if let Some(cached) = cache.as_ref()
                && cached.fetched_at.elapsed() < JWKS_CACHE_TTL
                && let Some(key) = cached.keys.iter().find(|k| k.kid == kid)
            {
                return Ok(key.clone());
            }
        }
        // Throttle on the last *attempt*, not on the last success: with an empty cache (or a
        // failing endpoint) every unknown-`kid` request would otherwise trigger an outbound call.
        if last_attempt.is_some_and(|at| at.elapsed() < JWKS_MIN_REFRESH_COOLDOWN) {
            return Err(PortError::security(format!(
                "Apple JWKS does not contain key id '{kid}' (refresh throttled)"
            )));
        }
        *last_attempt = Some(Instant::now());

        let keys = self.fetch_jwks().await?;
        keys.into_iter().find(|k| k.kid == kid).ok_or_else(|| {
            PortError::security(format!("Apple JWKS does not contain key id '{kid}'"))
        })
    }

    async fn verify_id_token(&self, id_token: &str) -> Result<AppleIdTokenClaims, PortError> {
        let mut segments = id_token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(PortError::security(
                "malformed Apple id_token: expected 3 segments",
            ));
        };

        let header_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|e| PortError::security(format!("invalid Apple id_token header b64: {e}")))?;
        let header: AppleIdTokenHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| PortError::security(format!("invalid Apple id_token header JSON: {e}")))?;

        if header.crit.is_some() {
            return Err(PortError::security(
                "unsupported critical JWS header extension ('crit') in Apple id_token",
            ));
        }

        if header.alg != "RS256" {
            return Err(PortError::security(format!(
                "unsupported Apple id_token alg '{}', expected 'RS256'",
                header.alg
            )));
        }

        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| PortError::security("Apple id_token missing 'kid' header"))?;

        let jwk = self.find_jwk(kid).await?;
        if jwk.kty != "RSA" {
            return Err(PortError::security("Apple JWK key type must be RSA"));
        }
        if let Some(ref key_use) = jwk.key_use
            && key_use != "sig"
        {
            return Err(PortError::security("Apple JWK key use must be 'sig'"));
        }
        if let Some(ref alg) = jwk.alg
            && alg != "RS256"
        {
            return Err(PortError::security("Apple JWK algorithm mismatch"));
        }

        let n = BASE64_URL_SAFE_NO_PAD
            .decode(&jwk.n)
            .map_err(|e| PortError::security(format!("invalid Apple JWK modulus 'n': {e}")))?;
        let e = BASE64_URL_SAFE_NO_PAD
            .decode(&jwk.e)
            .map_err(|e| PortError::security(format!("invalid Apple JWK exponent 'e': {e}")))?;
        let sig_bytes = BASE64_URL_SAFE_NO_PAD.decode(sig_b64).map_err(|e| {
            PortError::security(format!("invalid Apple id_token signature b64: {e}"))
        })?;

        let signing_input = id_token
            .as_bytes()
            .get(..header_b64.len() + 1 + payload_b64.len())
            .ok_or_else(|| PortError::security("malformed Apple id_token signing input"))?;

        let rsa_pub = RsaPublicKeyComponents { n, e };
        rsa_pub
            .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, &sig_bytes)
            .map_err(|_| {
                PortError::security("Apple id_token RS256 signature verification failed")
            })?;

        let payload_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| PortError::security(format!("invalid Apple id_token payload b64: {e}")))?;
        let claims: AppleIdTokenClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|e| PortError::security(format!("invalid Apple id_token claims JSON: {e}")))?;

        if claims.iss != APPLE_ISSUER {
            return Err(PortError::security(format!(
                "invalid Apple id_token issuer '{}'",
                claims.iss
            )));
        }
        if !claims.aud.iter().any(|a| a == &self.client_id) {
            return Err(PortError::security("Apple id_token audience mismatch"));
        }
        if claims.exp <= claims.iat {
            return Err(PortError::security(
                "invalid Apple id_token lifetime: exp must exceed iat",
            ));
        }
        let now = Utc::now().timestamp();
        if claims.exp <= now {
            return Err(PortError::security("Apple id_token has expired"));
        }
        if claims.iat > now.saturating_add(60) {
            return Err(PortError::security("Apple id_token issued in the future"));
        }
        if let Some(nbf) = claims.nbf
            && nbf > now.saturating_add(60)
        {
            return Err(PortError::security("Apple id_token is not yet valid (nbf)"));
        }
        if claims.sub.trim().is_empty() {
            return Err(PortError::security("Apple id_token missing subject"));
        }

        Ok(claims)
    }
}

#[async_trait]
impl OAuthProviderPort for AppleOAuthAdapter {
    fn provider(&self) -> OAuthProvider {
        OAuthProvider::Apple
    }

    fn build_authorization_url(&self, state: &str, code_challenge: &str) -> String {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("response_mode", "form_post")
            .append_pair("scope", "name email")
            .append_pair("state", state)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        format!("{}?{query}", self.auth_url)
    }

    async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<OAuthProfile, PortError> {
        let client_secret = self.generate_client_secret()?;
        let params = [
            ("code", code),
            ("client_id", &self.client_id),
            ("client_secret", client_secret.as_str()),
            ("redirect_uri", &self.redirect_uri),
            ("grant_type", "authorization_code"),
            ("code_verifier", code_verifier),
        ];

        let res = self
            .client
            .post(&self.token_url)
            .form(&params)
            .send()
            .await
            .map_err(|e| {
                PortError::external_service(
                    "apple",
                    format!("token request failed: {e}"),
                    Some(Box::new(e)),
                )
            })?;

        let status = res.status();
        let body_bytes = Zeroizing::new(
            read_response_body_limited("apple", res, MAX_OUTBOUND_RESPONSE_BYTES).await?,
        );

        if !status.is_success() {
            let body_str = sanitize_upstream_error_body(&body_bytes);
            return Err(PortError::external_service(
                "apple",
                format!("token exchange error ({status}): {body_str}"),
                None,
            ));
        }

        let token_data: AppleTokenResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
            PortError::external_service(
                "apple",
                format!("failed to parse Apple token response: {e}"),
                Some(Box::new(e)),
            )
        })?;
        drop(body_bytes);

        let claims = self.verify_id_token(&token_data.id_token).await?;
        drop(token_data);

        if !claims.email_verified {
            return Err(PortError::security("apple account email is not verified"));
        }

        let raw_email = claims
            .email
            .as_deref()
            .filter(|e| !e.trim().is_empty())
            .ok_or_else(|| PortError::security("apple id_token does not contain an email claim"))?;

        let email = EmailAddress::parse(raw_email).map_err(|e| {
            PortError::external_service("apple", format!("invalid email from apple: {e}"), None)
        })?;

        Ok(OAuthProfile {
            provider: OAuthProvider::Apple,
            provider_user_id: claims.sub,
            email,
            name: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, KeyPair, UnparsedPublicKey};

    use super::*;

    fn generate_test_p256_pem() -> Result<SecretString, Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| format!("keygen failed: {e}"))?;
        let b64 = BASE64_STANDARD.encode(pkcs8.as_ref());
        Ok(SecretString::from(format!(
            "-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----"
        )))
    }

    #[test]
    fn generates_verifiable_es256_client_secret() -> Result<(), Box<dyn std::error::Error>> {
        let pem = generate_test_p256_pem()?;
        let adapter = AppleOAuthAdapter::new(
            "com.example.web",
            "TEAM123456",
            "KEY1234567",
            &pem,
            "https://iam.example.com/api/v1/auth/oauth/apple/callback",
        )?;

        let jwt = adapter.generate_client_secret()?;
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: serde_json::Value =
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(parts[0])?)?;
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "KEY1234567");

        let claims: serde_json::Value =
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(parts[1])?)?;
        assert_eq!(claims["iss"], "TEAM123456");
        assert_eq!(claims["sub"], "com.example.web");
        assert_eq!(claims["aud"], "https://appleid.apple.com");

        // Verify ES256 signature using the corresponding P-256 public key
        let sig = BASE64_URL_SAFE_NO_PAD.decode(parts[2])?;
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let pub_key = UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_FIXED,
            adapter.key_pair.public_key().as_ref(),
        );
        pub_key
            .verify(signing_input.as_bytes(), &sig)
            .map_err(|_| "ES256 signature verification failed")?;

        Ok(())
    }

    #[test]
    fn authorization_url_uses_form_post_and_pkce() -> Result<(), Box<dyn std::error::Error>> {
        let pem = generate_test_p256_pem()?;
        let adapter = AppleOAuthAdapter::new(
            "com.example.web",
            "TEAM123456",
            "KEY1234567",
            &pem,
            "https://iam.example.com/api/v1/auth/oauth/apple/callback",
        )?;

        let url = adapter.build_authorization_url("state-abc", "challenge-xyz");
        assert!(url.starts_with("https://appleid.apple.com/auth/authorize?"));
        assert!(url.contains("response_mode=form_post"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("code_challenge=challenge-xyz"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("state=state-abc"));
        Ok(())
    }

    #[tokio::test]
    async fn failing_jwks_endpoint_is_not_refetched_inside_the_cooldown()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        });

        let adapter = AppleOAuthAdapter::with_endpoints(
            "client",
            "team",
            "key",
            &generate_test_p256_pem()?,
            "https://app.example/cb",
            "https://appleid.example/auth",
            format!("http://{addr}/token"),
            format!("http://{addr}/jwks"),
        )?;

        for _ in 0..3 {
            assert!(adapter.find_jwk("unknown-kid").await.is_err());
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a failing JWKS endpoint must be contacted at most once per cooldown window"
        );
        Ok(())
    }
}
