//! Deep Security Audit & Remediation Integration Tests
//!
//! Verifies all Phase 1 & Phase 2 security fixes:
//! - G-01 + NEW-09: Web-mode JSON token isolation & TokenDeliveryMode enforcement
//! - G-14: Multi-origin WebAuthn (`ALLOWED_ORIGINS`) & `rp_id` consistency
//! - G-03 + NEW-03: `amr` persistence across refresh without downgrade or escalation
//! - G-08 + NEW-01/02: Fail-closed bootstrap (no silent console/noop fallbacks)
//! - G-02: Zero-downtime JWKS key rotation (`previous_ed25519_public_keys`)
//! - G-05: KVKK/GDPR self-deletion, grace-period cancel, data export, and GC worker
//! - G-04 + NEW-08: Apple Sign-In `form_post` callback & `__Host-oauth_state` enforcement
//! - Trusted proxy IP resolution (`TRUSTED_PROXY_HEADER` + `TRUSTED_PROXY_CIDRS`)

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ConnectInfo;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, StatusCode};
use smallvec::smallvec;
use tokio::sync::RwLock;
use tower::ServiceExt;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, DiscoverableAuthentication,
    Passkey as WebauthnPasskey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse,
};

use korgan::adapters::inbound::http::{AppState, build_router};
use korgan::adapters::outbound::crypto::{Ed25519JwtService, WebauthnRsAdapter};
use korgan::adapters::outbound::mail::ConsoleMailProvider;
use korgan::adapters::outbound::oauth::NoopOAuthProvider;
use korgan::application::dto::{OAuthCallbackCommand, RefreshTokenCommand};
use korgan::application::use_cases::auth::RefreshSessionUseCase;
use korgan::application::workers::{EventBus, RetentionGcWorker};
use korgan::bootstrap::build_state;
use korgan::config::{MailProvider as ConfigMailProvider, Settings};
use korgan::domain::entities::{
    AccountStatus, AuditLog, OAuthAccount, OAuthProvider, Passkey, Session, User, UserMfa,
};
use korgan::domain::value_objects::{
    EmailAddress, PasskeyId, PasswordHash, RawPassword, RequestId, SessionId, TokenFamilyId,
    UserId, Username,
};
use korgan::ports::cache::{RateLimitStatus, RateLimiterPort, TokenStore};
use korgan::ports::errors::PortError;
use korgan::ports::repositories::{
    AuditLogRepository, OAuthAccountRepository, PasskeyRepository, SessionRepository,
    UserRepository,
};
use korgan::ports::services::{
    AccessTokenClaims, DecryptedSecret, HibpClient, OAuthProfile, OAuthProviderPort,
    PasswordHasher, SecretCipher, TokenSigner, TotpService, WebAuthnService,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TEST_ED25519_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIFSBy32VLsvjiPTGXm9ph2VZP5r6FjDhPLO303Qtn3P7\n-----END PRIVATE KEY-----";
const TEST_AES_KEY: &str = "EoX9enVeNrsuJbH6JMOBqg7qEq9/41ceeI0Q6S4lyAA=";

fn base_env() -> HashMap<String, String> {
    HashMap::from([
        (
            "DATABASE_URL".to_owned(),
            "postgres://u:p@localhost:5432/db".to_owned(),
        ),
        ("REDIS_URL".to_owned(), "redis://localhost:6379".to_owned()),
        (
            "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
            TEST_ED25519_PEM.to_owned(),
        ),
        (
            "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
            TEST_AES_KEY.to_owned(),
        ),
    ])
}

// ============================================================================
// Minimal In-Memory Test Doubles
// ============================================================================

#[derive(Default)]
struct MemUserRepo {
    users: RwLock<HashMap<UserId, User>>,
}

#[async_trait]
impl UserRepository for MemUserRepo {
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, PortError> {
        Ok(self.users.read().await.get(id).cloned())
    }
    async fn find_by_email(&self, email: &EmailAddress) -> Result<Option<User>, PortError> {
        Ok(self
            .users
            .read()
            .await
            .values()
            .find(|u| u.email == *email)
            .cloned())
    }
    async fn find_by_username(&self, username: &Username) -> Result<Option<User>, PortError> {
        Ok(self
            .users
            .read()
            .await
            .values()
            .find(|u| u.username.as_ref() == Some(username))
            .cloned())
    }
    async fn create(&self, user: &User) -> Result<(), PortError> {
        self.users.write().await.insert(user.id, user.clone());
        Ok(())
    }
    async fn update(&self, user: &User) -> Result<(), PortError> {
        self.users.write().await.insert(user.id, user.clone());
        Ok(())
    }
    async fn update_password(
        &self,
        _user_id: &UserId,
        _new_hash: &PasswordHash,
        _history_depth: u16,
    ) -> Result<(), PortError> {
        Ok(())
    }
    async fn get_password_history(
        &self,
        _user_id: &UserId,
        _limit: u32,
    ) -> Result<Vec<PasswordHash>, PortError> {
        Ok(Vec::new())
    }
    async fn find_mfa(&self, _user_id: &UserId) -> Result<Option<UserMfa>, PortError> {
        Ok(None)
    }
    async fn save_mfa(&self, _mfa: &UserMfa) -> Result<(), PortError> {
        Ok(())
    }
    async fn delete_mfa(&self, _user_id: &UserId) -> Result<(), PortError> {
        Ok(())
    }
    async fn consume_backup_code(
        &self,
        _user_id: &UserId,
        _code_hash: &str,
    ) -> Result<bool, PortError> {
        Ok(false)
    }
    async fn record_failed_login_atomic(
        &self,
        _user_id: &UserId,
        _max_attempts: u16,
        _lockout_until: DateTime<Utc>,
        _now: DateTime<Utc>,
    ) -> Result<(u16, Option<DateTime<Utc>>), PortError> {
        Ok((0, None))
    }
    async fn reset_failed_logins(
        &self,
        _user_id: &UserId,
        _now: DateTime<Utc>,
    ) -> Result<(), PortError> {
        Ok(())
    }
    async fn list_paginated(&self, _limit: u32, _offset: u64) -> Result<Vec<User>, PortError> {
        Ok(self.users.read().await.values().cloned().collect())
    }
    async fn count_all(&self) -> Result<u64, PortError> {
        Ok(self.users.read().await.len() as u64)
    }
    async fn find_due_for_deletion(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<UserId>, PortError> {
        Ok(self
            .users
            .read()
            .await
            .values()
            .filter(|u| {
                u.status == AccountStatus::PendingDeletion
                    && u.deletion_scheduled_at.is_some_and(|at| at <= now)
            })
            .take(limit as usize)
            .map(|u| u.id)
            .collect())
    }
}

#[derive(Default)]
struct MemSessionRepo {
    sessions: RwLock<HashMap<SessionId, Session>>,
}

#[async_trait]
impl SessionRepository for MemSessionRepo {
    async fn create(&self, session: &Session) -> Result<(), PortError> {
        self.sessions
            .write()
            .await
            .insert(session.id, session.clone());
        Ok(())
    }
    async fn find_by_id(&self, id: &SessionId) -> Result<Option<Session>, PortError> {
        Ok(self.sessions.read().await.get(id).cloned())
    }
    async fn find_by_token_hash(&self, hash: &str) -> Result<Option<Session>, PortError> {
        Ok(self
            .sessions
            .read()
            .await
            .values()
            .find(|s| s.refresh_token_hash == hash)
            .cloned())
    }
    async fn list_by_user_id(
        &self,
        user_id: &UserId,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<Session>, PortError> {
        Ok(self
            .sessions
            .read()
            .await
            .values()
            .filter(|s| s.user_id == *user_id)
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect())
    }
    async fn rotate_atomic(
        &self,
        old_token_hash: &str,
        new_session: &Session,
    ) -> Result<Option<Session>, PortError> {
        let mut guard = self.sessions.write().await;
        let old_id = guard
            .values()
            .find(|s| {
                s.refresh_token_hash == old_token_hash
                    && !s.is_replaced
                    && s.revoked_at.is_none()
                    && s.expires_at > Utc::now()
            })
            .map(|s| s.id);
        let Some(id) = old_id else {
            return Ok(None);
        };
        let Some(old) = guard.get_mut(&id) else {
            return Ok(None);
        };
        old.is_replaced = true;
        old.last_active_at = new_session.last_active_at;
        let mut persisted_new = new_session.clone();
        persisted_new.amr = old.amr.clone();
        let old_clone = old.clone();
        guard.insert(persisted_new.id, persisted_new);
        Ok(Some(old_clone))
    }
    async fn update(&self, session: &Session) -> Result<(), PortError> {
        self.sessions
            .write()
            .await
            .insert(session.id, session.clone());
        Ok(())
    }
    async fn revoke_by_id_and_user_id(
        &self,
        id: &SessionId,
        user_id: &UserId,
        reason: &str,
    ) -> Result<Option<SessionId>, PortError> {
        let mut guard = self.sessions.write().await;
        if let Some(s) = guard.get_mut(id)
            && s.user_id == *user_id
            && s.revoked_at.is_none()
        {
            s.revoke(reason, Utc::now());
            return Ok(Some(*id));
        }
        Ok(None)
    }
    async fn revoke_family(
        &self,
        family_id: &TokenFamilyId,
        reason: &str,
    ) -> Result<Vec<SessionId>, PortError> {
        let mut guard = self.sessions.write().await;
        let mut revoked = Vec::new();
        for s in guard.values_mut() {
            if s.token_family_id == *family_id && s.revoked_at.is_none() {
                s.revoke(reason, Utc::now());
                revoked.push(s.id);
            }
        }
        Ok(revoked)
    }
    async fn revoke_all_user_sessions(
        &self,
        user_id: &UserId,
        except_session: Option<&SessionId>,
        reason: &str,
    ) -> Result<Vec<SessionId>, PortError> {
        let mut guard = self.sessions.write().await;
        let mut revoked = Vec::new();
        for s in guard.values_mut() {
            if s.user_id == *user_id
                && except_session.is_none_or(|ex| s.id != *ex)
                && s.revoked_at.is_none()
            {
                s.revoke(reason, Utc::now());
                revoked.push(s.id);
            }
        }
        Ok(revoked)
    }
    async fn purge_expired(&self, _max_purge: u32) -> Result<u64, PortError> {
        Ok(0)
    }
}

#[derive(Default)]
struct MemTokenStore {
    map: RwLock<HashMap<String, String>>,
}

#[async_trait]
impl TokenStore for MemTokenStore {
    async fn set_token(&self, key: &str, val: &str, _ttl: Duration) -> Result<(), PortError> {
        self.map
            .write()
            .await
            .insert(key.to_owned(), val.to_owned());
        Ok(())
    }
    async fn get_token(&self, key: &str) -> Result<Option<String>, PortError> {
        Ok(self.map.read().await.get(key).cloned())
    }
    async fn delete_token(&self, key: &str) -> Result<(), PortError> {
        self.map.write().await.remove(key);
        Ok(())
    }
    async fn get_and_delete(&self, key: &str) -> Result<Option<String>, PortError> {
        Ok(self.map.write().await.remove(key))
    }
    async fn consume_token(&self, key: &str, expected: &str) -> Result<bool, PortError> {
        let mut guard = self.map.write().await;
        if guard.get(key).map(String::as_str) == Some(expected) {
            guard.remove(key);
            Ok(true)
        } else {
            Ok(false)
        }
    }
    async fn set_if_not_exists(
        &self,
        key: &str,
        val: &str,
        _ttl: Duration,
    ) -> Result<bool, PortError> {
        let mut guard = self.map.write().await;
        if guard.contains_key(key) {
            Ok(false)
        } else {
            guard.insert(key.to_owned(), val.to_owned());
            Ok(true)
        }
    }
}

#[derive(Default)]
struct MemAuditRepo {
    logs: RwLock<Vec<AuditLog>>,
}

#[async_trait]
impl AuditLogRepository for MemAuditRepo {
    async fn append(&self, entry: &AuditLog) -> Result<(), PortError> {
        self.logs.write().await.push(entry.clone());
        Ok(())
    }
    async fn list_by_user_id(
        &self,
        user_id: &UserId,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<AuditLog>, PortError> {
        Ok(self
            .logs
            .read()
            .await
            .iter()
            .filter(|l| l.user_id == Some(*user_id))
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect())
    }
    async fn list_recent(&self, limit: u32, offset: u64) -> Result<Vec<AuditLog>, PortError> {
        Ok(self
            .logs
            .read()
            .await
            .iter()
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect())
    }
}

#[derive(Default)]
struct MemOAuthRepo {
    accounts: RwLock<Vec<OAuthAccount>>,
}

#[async_trait]
impl OAuthAccountRepository for MemOAuthRepo {
    async fn find_by_provider_and_id(
        &self,
        provider: OAuthProvider,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, PortError> {
        Ok(self
            .accounts
            .read()
            .await
            .iter()
            .find(|a| a.provider == provider && a.provider_user_id == provider_user_id)
            .cloned())
    }
    async fn create(&self, account: &OAuthAccount) -> Result<(), PortError> {
        self.accounts.write().await.push(account.clone());
        Ok(())
    }
    async fn list_by_user_id(&self, user_id: &UserId) -> Result<Vec<OAuthAccount>, PortError> {
        Ok(self
            .accounts
            .read()
            .await
            .iter()
            .filter(|a| a.user_id == *user_id)
            .cloned()
            .collect())
    }
}

#[derive(Default)]
struct MemPasskeyRepo {
    passkeys: RwLock<Vec<Passkey>>,
}

#[async_trait]
impl PasskeyRepository for MemPasskeyRepo {
    async fn save(&self, passkey: &Passkey) -> Result<(), PortError> {
        self.passkeys.write().await.push(passkey.clone());
        Ok(())
    }
    async fn find_by_credential_id(&self, cid: &[u8]) -> Result<Option<Passkey>, PortError> {
        Ok(self
            .passkeys
            .read()
            .await
            .iter()
            .find(|p| p.credential_id.as_slice() == cid)
            .cloned())
    }
    async fn find_by_id(&self, id: &PasskeyId) -> Result<Option<Passkey>, PortError> {
        Ok(self
            .passkeys
            .read()
            .await
            .iter()
            .find(|p| p.id == *id)
            .cloned())
    }
    async fn list_by_user_id(&self, user_id: &UserId) -> Result<Vec<Passkey>, PortError> {
        Ok(self
            .passkeys
            .read()
            .await
            .iter()
            .filter(|p| p.user_id == *user_id)
            .cloned()
            .collect())
    }
    async fn delete_by_id_and_user_id(
        &self,
        id: &PasskeyId,
        user_id: &UserId,
    ) -> Result<bool, PortError> {
        let mut guard = self.passkeys.write().await;
        let before = guard.len();
        guard.retain(|p| !(p.id == *id && p.user_id == *user_id));
        Ok(guard.len() < before)
    }
}

struct StubRateLimiter {
    seen_keys: RwLock<Vec<String>>,
}

impl Default for StubRateLimiter {
    fn default() -> Self {
        Self {
            seen_keys: RwLock::new(Vec::new()),
        }
    }
}

#[async_trait]
impl RateLimiterPort for StubRateLimiter {
    async fn check_and_increment(
        &self,
        key: &str,
        limit: u32,
        _window: Duration,
    ) -> Result<RateLimitStatus, PortError> {
        self.seen_keys.write().await.push(key.to_owned());
        Ok(RateLimitStatus {
            allowed: true,
            limit,
            remaining: limit.saturating_sub(1),
            reset_epoch_secs: 0,
            retry_after_secs: None,
        })
    }
    async fn reset(&self, _key: &str) -> Result<(), PortError> {
        Ok(())
    }
}

struct StubHasher;
#[async_trait]
impl PasswordHasher for StubHasher {
    async fn hash_password(&self, _password: &RawPassword) -> Result<PasswordHash, PortError> {
        PasswordHash::new(
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
        )
        .map_err(|e| PortError::crypto(e.to_string()))
    }
    async fn verify_password(
        &self,
        _password: &RawPassword,
        _hash: &PasswordHash,
    ) -> Result<bool, PortError> {
        Ok(true)
    }
    async fn verify_against_dummy_hash(&self, _password: &RawPassword) -> Result<(), PortError> {
        Ok(())
    }
}

struct StubCipher;
impl SecretCipher for StubCipher {
    fn encrypt_with_aad(&self, p: &[u8], _aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PortError> {
        Ok((p.to_vec(), vec![0u8; 12]))
    }
    fn decrypt_with_aad(
        &self,
        c: &[u8],
        _n: &[u8],
        _aad: &[u8],
    ) -> Result<DecryptedSecret, PortError> {
        Ok(DecryptedSecret::new(c.to_vec()))
    }
    fn backup_code_hash(&self, _code: &str) -> Result<String, PortError> {
        Ok(String::new())
    }
}

struct StubTotp;
impl TotpService for StubTotp {
    fn generate_secret(&self) -> Result<Vec<u8>, PortError> {
        Ok(vec![1u8; 20])
    }
    fn generate_qr_code_svg(
        &self,
        _: &EmailAddress,
        _: &[u8],
        _: &str,
    ) -> Result<String, PortError> {
        Ok("<svg/>".to_owned())
    }
    fn verify_code(&self, _: &[u8], _: &str, _: u64) -> Result<bool, PortError> {
        Ok(true)
    }
}

struct StubHibp;
#[async_trait]
impl HibpClient for StubHibp {
    async fn is_password_breached(&self, _: &RawPassword) -> Result<bool, PortError> {
        Ok(false)
    }
}

struct StubWebAuthn;
impl WebAuthnService for StubWebAuthn {
    fn start_registration(
        &self,
        _: &UserId,
        _: &str,
        _: &[Passkey],
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), PortError> {
        Err(PortError::external_service("webauthn", "stub", None))
    }
    fn finish_registration(
        &self,
        _: &RegisterPublicKeyCredential,
        _: &PasskeyRegistration,
    ) -> Result<WebauthnPasskey, PortError> {
        Err(PortError::external_service("webauthn", "stub", None))
    }
    fn start_discoverable_login(
        &self,
    ) -> Result<(RequestChallengeResponse, DiscoverableAuthentication), PortError> {
        Err(PortError::external_service("webauthn", "stub", None))
    }
    fn finish_discoverable_login(
        &self,
        _: &PublicKeyCredential,
        _: DiscoverableAuthentication,
        _: &[Passkey],
    ) -> Result<(AuthenticationResult, WebauthnPasskey), PortError> {
        Err(PortError::external_service("webauthn", "stub", None))
    }
}

struct MockAppleOAuth {
    email: EmailAddress,
}

#[async_trait]
impl OAuthProviderPort for MockAppleOAuth {
    fn provider(&self) -> OAuthProvider {
        OAuthProvider::Apple
    }
    fn build_authorization_url(&self, state: &str, code_challenge: &str) -> String {
        format!(
            "https://appleid.apple.com/auth/authorize?response_mode=form_post&state={state}&code_challenge={code_challenge}&code_challenge_method=S256"
        )
    }
    async fn exchange_code(&self, _code: &str, _verifier: &str) -> Result<OAuthProfile, PortError> {
        Ok(OAuthProfile {
            provider: OAuthProvider::Apple,
            provider_user_id: "apple-sub-001".to_owned(),
            email: self.email.clone(),
            name: None,
        })
    }
}

type TestAppBundle = (
    axum::Router,
    Arc<MemUserRepo>,
    Arc<MemSessionRepo>,
    Arc<MemTokenStore>,
    Arc<MemAuditRepo>,
    Arc<StubRateLimiter>,
    Arc<Ed25519JwtService>,
);

fn build_test_app(
    settings: Arc<Settings>,
    apple_oauth: Option<Arc<dyn OAuthProviderPort>>,
) -> Result<TestAppBundle, Box<dyn std::error::Error>> {
    let user_repo = Arc::new(MemUserRepo::default());
    let session_repo = Arc::new(MemSessionRepo::default());
    let audit_repo = Arc::new(MemAuditRepo::default());
    let oauth_repo = Arc::new(MemOAuthRepo::default());
    let passkey_repo = Arc::new(MemPasskeyRepo::default());
    let token_store = Arc::new(MemTokenStore::default());
    let rate_limiter = Arc::new(StubRateLimiter::default());
    let token_signer = Arc::new(Ed25519JwtService::generate(Some("active-kid".to_owned()))?);
    let (event_bus, _rx) = EventBus::new(64);
    let pg_pool = sqlx::PgPool::connect_lazy("postgres://u:p@localhost:5432/db")?;
    let redis_pool = deadpool_redis::Config::from_url("redis://localhost:6379")
        .create_pool(Some(deadpool_redis::Runtime::Tokio1))?;

    let state = AppState::with_all_ports(
        settings,
        user_repo.clone(),
        session_repo.clone(),
        audit_repo.clone(),
        oauth_repo,
        passkey_repo,
        token_store.clone(),
        rate_limiter.clone(),
        Arc::new(StubHasher),
        token_signer.clone(),
        Arc::new(StubCipher),
        Arc::new(StubTotp),
        Arc::new(StubHibp),
        Arc::new(ConsoleMailProvider::new("no-reply@example.com")),
        Arc::new(NoopOAuthProvider::new(OAuthProvider::Google)),
        Arc::new(NoopOAuthProvider::new(OAuthProvider::GitHub)),
        apple_oauth,
        Arc::new(StubWebAuthn),
        event_bus,
        pg_pool,
        redis_pool,
    );

    let router = build_router(state)?;
    Ok((
        router,
        user_repo,
        session_repo,
        token_store,
        audit_repo,
        rate_limiter,
        token_signer,
    ))
}

// ============================================================================
// 1. [G-08 + NEW-01/02] Fail-Closed Bootstrap Tests
// ============================================================================

#[test]
fn fail_closed_rejects_unimplemented_ses_mail_provider() {
    let mut env = base_env();
    env.insert("MAIL_PROVIDER".to_owned(), "ses".to_owned());
    let res = Settings::load_from_env(env);
    assert!(
        res.is_err(),
        "MAIL_PROVIDER=ses must be rejected at config validation"
    );
}

#[tokio::test]
async fn fail_closed_bootstrap_rejects_ses_and_incomplete_resend_and_oauth() -> TestResult {
    // 1. Manually mutated Settings with Ses must fail closed in build_state (never fall back to Console)
    let mut settings = Settings::load_from_env(base_env())?;
    settings.mail.provider = ConfigMailProvider::Ses;
    let err = build_state(Arc::new(settings))
        .err()
        .ok_or("expected BootstrapError for SES")?;
    assert!(err.to_string().contains("ses"));

    // 2. Resend with missing api_key must fail closed in build_state
    let mut settings = Settings::load_from_env(base_env())?;
    settings.mail.provider = ConfigMailProvider::Resend;
    settings.mail.resend.api_key = None;
    let err = build_state(Arc::new(settings))
        .err()
        .ok_or("expected BootstrapError for missing Resend api_key")?;
    assert!(err.to_string().contains("resend"));

    // 3. Enabled Google OAuth with missing secret must fail closed in build_state
    let mut settings = Settings::load_from_env(base_env())?;
    settings.oauth.google.enabled = true;
    settings.oauth.google.client_id = Some("cid".to_owned());
    settings.oauth.google.client_secret = None;
    let err = build_state(Arc::new(settings))
        .err()
        .ok_or("expected BootstrapError for incomplete Google OAuth")?;
    assert!(err.to_string().contains("google"));

    // 4. Enabled Apple OAuth with missing private_key_pem must fail closed in build_state
    let mut settings = Settings::load_from_env(base_env())?;
    settings.oauth.apple.enabled = true;
    settings.oauth.apple.client_id = Some("com.example.web".to_owned());
    settings.oauth.apple.team_id = Some("TEAM123456".to_owned());
    settings.oauth.apple.key_id = Some("KEY1234567".to_owned());
    settings.oauth.apple.private_key_pem = None;
    let err = build_state(Arc::new(settings))
        .err()
        .ok_or("expected BootstrapError for incomplete Apple OAuth")?;
    assert!(err.to_string().contains("apple"));

    Ok(())
}

// ============================================================================
// 2. [G-14] Multi-Origin WebAuthn Tests
// ============================================================================

#[test]
fn webauthn_multi_origin_config_and_rp_id_consistency() -> TestResult {
    // Valid multi-origin matching rp_id
    let mut env = base_env();
    env.insert(
        "KORGAN__WEBAUTHN__RP_ID".to_owned(),
        "example.com".to_owned(),
    );
    env.insert(
        "KORGAN__WEBAUTHN__ALLOWED_ORIGINS".to_owned(),
        "https://app.example.com,https://admin.example.com".to_owned(),
    );
    let settings = Settings::load_from_env(env)?;
    assert_eq!(
        settings.webauthn.effective_origins(),
        vec!["https://app.example.com", "https://admin.example.com"]
    );
    let adapter = WebauthnRsAdapter::new_with_origins(
        &settings.webauthn.rp_id,
        &settings.webauthn.effective_origins(),
    )?;
    let _ = adapter.start_discoverable_login()?;

    // Invalid origin not matching rp_id must be rejected at startup validation
    let mut bad_env = base_env();
    bad_env.insert(
        "KORGAN__WEBAUTHN__RP_ID".to_owned(),
        "example.com".to_owned(),
    );
    bad_env.insert(
        "KORGAN__WEBAUTHN__ALLOWED_ORIGINS".to_owned(),
        "https://app.example.com,https://evil.org".to_owned(),
    );
    let err = Settings::load_from_env(bad_env)
        .err()
        .ok_or("expected rp_id mismatch rejection")?;
    assert!(
        err.to_string()
            .contains("not consistent with webauthn.rp_id")
    );

    Ok(())
}

// ============================================================================
// 3. [G-02] Zero-Downtime JWKS Key Rotation Tests
// ============================================================================

#[tokio::test]
async fn jwks_rotation_publishes_and_verifies_previous_ed25519_public_keys() -> TestResult {
    let retired = Ed25519JwtService::generate(Some("korgan-key-0".to_owned()))?;
    let retired_pub_b64 = BASE64_URL_SAFE_NO_PAD.encode(retired.verifying_key().to_bytes());

    let mut env = base_env();
    env.insert("KORGAN__RATE_LIMIT__ENABLED".to_owned(), "false".to_owned());
    env.insert(
        "KORGAN__CRYPTO__PREVIOUS_ED25519_PUBLIC_KEYS".to_owned(),
        format!("korgan-key-0={retired_pub_b64}"),
    );
    let settings = Arc::new(Settings::load_from_env(env)?);
    let (state, _worker) = build_state(settings).map_err(|e| e.to_string())?;
    let app = build_router(state)?;

    // 1. /.well-known/jwks.json exposes both active key (index 0) and retired key
    let res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/jwks.json")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX).await?;
    let jwks: serde_json::Value = serde_json::from_slice(&body)?;
    let keys = jwks["keys"].as_array().ok_or("missing keys array")?;
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["kid"], "korgan-key-1");
    assert_eq!(keys[1]["kid"], "korgan-key-0");

    // 2. Active kid collision is rejected at config validation
    let mut dup_env = base_env();
    dup_env.insert(
        "KORGAN__CRYPTO__PREVIOUS_ED25519_PUBLIC_KEYS".to_owned(),
        format!("korgan-key-1={retired_pub_b64}"),
    );
    assert!(Settings::load_from_env(dup_env).is_err());

    // 3. Expired retired key is omitted from JWKS and rejected for JWT verification
    let expired_json = serde_json::json!([{
        "kid": "korgan-key-0",
        "public_key_pem": retired_pub_b64,
        "expires_at": "2020-01-01T00:00:00Z"
    }])
    .to_string();
    let mut exp_env = base_env();
    exp_env.insert("KORGAN__RATE_LIMIT__ENABLED".to_owned(), "false".to_owned());
    exp_env.insert(
        "KORGAN__CRYPTO__PREVIOUS_ED25519_PUBLIC_KEYS".to_owned(),
        expired_json,
    );
    let exp_settings = Arc::new(Settings::load_from_env(exp_env)?);
    let (exp_state, _worker2) = build_state(exp_settings).map_err(|e| e.to_string())?;
    let exp_app = build_router(exp_state)?;

    let exp_res = exp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/jwks.json")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(exp_res.status(), StatusCode::OK);
    let exp_body = axum::body::to_bytes(exp_res.into_body(), usize::MAX).await?;
    let exp_jwks: serde_json::Value = serde_json::from_slice(&exp_body)?;
    let exp_keys = exp_jwks["keys"].as_array().ok_or("missing keys array")?;
    assert_eq!(exp_keys.len(), 1);
    assert_eq!(exp_keys[0]["kid"], "korgan-key-1");

    let now = Utc::now().timestamp();
    let claims = korgan::ports::services::AccessTokenClaims {
        sub: UserId::new(),
        sid: SessionId::new(),
        iss: std::borrow::Cow::Borrowed("https://auth.korgan.test"),
        aud: std::borrow::Cow::Borrowed("https://api.korgan.test"),
        exp: now + 300,
        iat: now,
        jti: uuid::Uuid::now_v7().to_string(),
        auth_time: now,
        amr: smallvec::smallvec![std::borrow::Cow::Borrowed("pwd")],
    };
    let old_token = retired.sign_access_token(&claims)?;
    let auth_res = exp_app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/users/me")
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {old_token}"),
                )
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(auth_res.status(), StatusCode::UNAUTHORIZED);

    Ok(())
}

// ============================================================================
// 4. [G-03 + NEW-03] AMR Persistence Across Refresh Without Downgrade/Escalation
// ============================================================================

#[tokio::test]
async fn refresh_preserves_passkey_amr_and_never_escalates_pwd_to_mfa() -> TestResult {
    let user_repo = Arc::new(MemUserRepo::default());
    let session_repo = Arc::new(MemSessionRepo::default());
    let token_store = Arc::new(MemTokenStore::default());
    let signer = Arc::new(Ed25519JwtService::generate(Some("k1".to_owned()))?);
    let (event_bus, _rx) = EventBus::new(16);

    let mut user = User::new(EmailAddress::parse("amr@example.com")?, None, None);
    user.status = AccountStatus::Active;
    // User enables MFA *after* an older pwd-only session existed
    user.mfa_enabled = true;
    user_repo.create(&user).await?;

    let use_case = RefreshSessionUseCase::new(
        session_repo.clone(),
        user_repo.clone(),
        signer.clone(),
        token_store,
        event_bus,
        Duration::from_secs(900),
        Duration::from_secs(86_400),
        "https://iam.example.com",
        "korgan",
    );

    // Case A: Passkey session preserves ["passkey"] after refresh
    let raw_pk_token = "passkey-refresh-token-secret-value-123456";
    let pk_hash = korgan::application::use_cases::token_utils::hash_token(raw_pk_token);
    let pk_session = Session::new(
        user.id,
        pk_hash,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        None,
        chrono::Duration::hours(24),
    )
    .with_amr(smallvec![Cow::Borrowed("passkey")]);
    session_repo.create(&pk_session).await?;

    let refreshed_pk = use_case
        .execute(RefreshTokenCommand {
            refresh_token: raw_pk_token.to_owned(),
            ip_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            user_agent: None,
            request_id: RequestId::new(),
        })
        .await?;
    let pk_claims = signer.verify_access_token(&refreshed_pk.access_token)?;
    assert_eq!(pk_claims.amr.as_slice(), &[Cow::Borrowed("passkey")]);

    // Case B: Password-only session MUST NOT escalate to ["pwd", "mfa"] even though user.mfa_enabled == true
    let raw_pwd_token = "pwd-only-refresh-token-secret-value-123456";
    let pwd_hash = korgan::application::use_cases::token_utils::hash_token(raw_pwd_token);
    let pwd_session = Session::new(
        user.id,
        pwd_hash,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        None,
        chrono::Duration::hours(24),
    )
    .with_amr(smallvec![Cow::Borrowed("pwd")]);
    session_repo.create(&pwd_session).await?;

    let refreshed_pwd = use_case
        .execute(RefreshTokenCommand {
            refresh_token: raw_pwd_token.to_owned(),
            ip_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            user_agent: None,
            request_id: RequestId::new(),
        })
        .await?;
    let pwd_claims = signer.verify_access_token(&refreshed_pwd.access_token)?;
    assert_eq!(pwd_claims.amr.as_slice(), &[Cow::Borrowed("pwd")]);

    Ok(())
}

// ============================================================================
// 5. [G-05] KVKK/GDPR Self-Deletion, Cancellation, Export & GC Worker
// ============================================================================

#[tokio::test]
async fn gdpr_self_deletion_cancel_export_and_gc_lifecycle() -> TestResult {
    let settings = Arc::new(Settings::load_from_env(base_env())?);
    let (app, user_repo, session_repo, token_store, _audit_repo, _rl, signer) =
        build_test_app(settings.clone(), None)?;

    let mut user = User::new(
        EmailAddress::parse("gdpr@example.com")?,
        Some(Username::new("gdpr_user")?),
        None,
    );
    user.status = AccountStatus::Active;
    user_repo.create(&user).await?;

    let session = Session::new(
        user.id,
        "hash_primary".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some("TestBrowser/1.0".to_owned()),
        Some("Laptop".to_owned()),
        chrono::Duration::hours(24),
    )
    .with_amr(smallvec![Cow::Borrowed("pwd")]);
    session_repo.create(&session).await?;

    let other_session = Session::new(
        user.id,
        "hash_other".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        Some("Phone".to_owned()),
        chrono::Duration::hours(24),
    );
    session_repo.create(&other_session).await?;

    let now = Utc::now().timestamp();
    let fresh_token = signer.sign_access_token(&AccessTokenClaims {
        sub: user.id,
        sid: session.id,
        iss: Cow::Owned(settings.auth.issuer.clone()),
        aud: Cow::Owned(settings.auth.audience.clone()),
        exp: now + 900,
        iat: now,
        jti: uuid::Uuid::now_v7().to_string(),
        auth_time: now,
        amr: smallvec![Cow::Borrowed("pwd")],
    })?;

    // 0. Export is a Step-Up operation: a stale auth_time must be rejected with 403.
    let stale_export_token = signer.sign_access_token(&AccessTokenClaims {
        sub: user.id,
        sid: session.id,
        iss: Cow::Owned(settings.auth.issuer.clone()),
        aud: Cow::Owned(settings.auth.audience.clone()),
        exp: now + 900,
        iat: now,
        jti: uuid::Uuid::now_v7().to_string(),
        auth_time: now - 3_600,
        amr: smallvec![Cow::Borrowed("pwd")],
    })?;
    let stale_export_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/users/me/export")
                .header(AUTHORIZATION, format!("Bearer {stale_export_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(stale_export_res.status(), StatusCode::FORBIDDEN);

    // 1. Export personal data
    let export_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/users/me/export")
                .header(AUTHORIZATION, format!("Bearer {fresh_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(export_res.status(), StatusCode::OK);
    let export_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(export_res.into_body(), usize::MAX).await?)?;
    assert_eq!(export_json["profile"]["email"], "gdpr@example.com");
    assert_eq!(export_json["sessions"].as_array().map(Vec::len), Some(2));

    // 2. Schedule self-deletion (Step-Up required: stale auth_time must be rejected with 403)
    let stale_token = signer.sign_access_token(&AccessTokenClaims {
        sub: user.id,
        sid: session.id,
        iss: Cow::Owned(settings.auth.issuer.clone()),
        aud: Cow::Owned(settings.auth.audience.clone()),
        exp: now + 900,
        iat: now,
        jti: uuid::Uuid::now_v7().to_string(),
        auth_time: now - 3_600,
        amr: smallvec![Cow::Borrowed("pwd")],
    })?;
    let stale_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/users/me")
                .header(AUTHORIZATION, format!("Bearer {stale_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(stale_res.status(), StatusCode::FORBIDDEN);

    // Fresh Step-Up token succeeds -> PendingDeletion, revokes other_session
    let del_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/users/me")
                .header(AUTHORIZATION, format!("Bearer {fresh_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(del_res.status(), StatusCode::OK);
    let del_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(del_res.into_body(), usize::MAX).await?)?;
    assert_eq!(del_json["status"], "pending_deletion");
    assert!(del_json["deletion_scheduled_at"].as_str().is_some());

    // Other session must be revoked & blacklisted
    let other_after = session_repo
        .find_by_id(&other_session.id)
        .await?
        .ok_or("missing other session")?;
    assert!(other_after.is_revoked());
    assert!(
        token_store
            .get_token(&format!("blacklist:session:{}", other_session.id))
            .await?
            .is_some()
    );

    // Normal /users/me is blocked while PendingDeletion
    let blocked_me = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/users/me")
                .header(AUTHORIZATION, format!("Bearer {fresh_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(blocked_me.status(), StatusCode::FORBIDDEN);

    // 3. Cancel pending deletion during grace period -> restored to Active
    let cancel_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/users/me/deletion/cancel")
                .header(AUTHORIZATION, format!("Bearer {fresh_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(cancel_res.status(), StatusCode::OK);
    let cancel_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(cancel_res.into_body(), usize::MAX).await?)?;
    assert_eq!(cancel_json["status"], "active");

    // 4. RetentionGcWorker permanently anonymizes grace-period-elapsed accounts and revokes active sessions
    let mut expired_user = user_repo
        .find_by_id(&user.id)
        .await?
        .ok_or("missing user")?;
    expired_user.status = AccountStatus::PendingDeletion;
    expired_user.deletion_scheduled_at = Some(Utc::now() - chrono::Duration::minutes(5));
    user_repo.update(&expired_user).await?;

    let gc = RetentionGcWorker::new(
        session_repo.clone(),
        user_repo.clone(),
        Duration::from_secs(60),
        100,
        Duration::from_secs(3_600),
    )
    .with_token_store(token_store.clone());
    gc.purge_once().await;

    let purged = user_repo
        .find_by_id(&user.id)
        .await?
        .ok_or("missing anonymized user")?;
    assert_eq!(purged.status, AccountStatus::Deactivated);
    assert!(purged.email.as_str().ends_with("@anonymized.invalid"));
    assert!(purged.username.is_none());
    assert!(purged.deletion_scheduled_at.is_none());
    assert!(
        session_repo
            .find_by_id(&session.id)
            .await?
            .ok_or("missing primary session")?
            .is_revoked()
    );
    assert!(
        token_store
            .get_token(&format!("blacklist:session:{}", session.id))
            .await?
            .is_some()
    );

    Ok(())
}

// ============================================================================
// 6. [G-04 + G-01 + NEW-08] Apple Sign-In form_post & Unprefixed Cookie Rejection
// ============================================================================

#[tokio::test]
async fn apple_oauth_form_post_works_with_web_isolation_and_rejects_unprefixed_state() -> TestResult
{
    let settings = Arc::new(Settings::load_from_env(base_env())?);
    let apple = Arc::new(MockAppleOAuth {
        email: EmailAddress::parse("appleuser@privaterelay.appleid.com")?,
    });
    let (app, _user_repo, _session_repo, _token_store, _audit_repo, _rl, _signer) =
        build_test_app(settings, Some(apple))?;

    // 1. Generate Apple OAuth URL -> __Host-oauth_state uses SameSite=None
    let url_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/oauth/apple/url")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(url_res.status(), StatusCode::OK);
    let state_cookie = url_res
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing Set-Cookie")?
        .to_owned();
    assert!(state_cookie.contains("__Host-oauth_state="));
    assert!(state_cookie.contains("SameSite=None"));
    assert!(state_cookie.contains("Secure"));
    assert!(state_cookie.contains("HttpOnly"));

    let url_body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(url_res.into_body(), usize::MAX).await?)?;
    let state_val = url_body["state"].as_str().ok_or("missing state")?;
    assert!(
        url_body["url"]
            .as_str()
            .is_some_and(|u| u.contains("response_mode=form_post"))
    );

    // 2. Unprefixed `oauth_state` cookie MUST be rejected (NEW-08 cookie-tossing defense)
    let tossed_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/oauth/apple/callback")
                .header(ORIGIN, "https://appleid.apple.com")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, format!("oauth_state={state_val}"))
                .body(Body::from(format!("code=apple-code-1&state={state_val}")))?,
        )
        .await?;
    assert_eq!(tossed_res.status(), StatusCode::FORBIDDEN);

    // 3. Re-generate state and submit valid Apple form_post callback in Web mode
    let url_res2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/oauth/apple/url")
                .body(Body::empty())?,
        )
        .await?;
    let url_body2: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(url_res2.into_body(), usize::MAX).await?)?;
    let state2 = url_body2["state"].as_str().ok_or("missing state2")?;

    let cb_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/oauth/apple/callback")
                .header(ORIGIN, "https://appleid.apple.com")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("X-Client-Type", "web")
                .header(COOKIE, format!("__Host-oauth_state={state2}"))
                .body(Body::from(format!("code=apple-code-2&state={state2}")))?,
        )
        .await?;
    assert_eq!(cb_res.status(), StatusCode::OK);

    // Verify HttpOnly cookies set and JSON body hides tokens (G-01)
    let set_cookies: Vec<String> = cb_res
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("__Host-access_token="))
    );
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("__Host-refresh_token="))
    );

    let cb_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(cb_res.into_body(), usize::MAX).await?)?;
    assert!(cb_json.get("access_token").is_none());
    assert!(cb_json.get("refresh_token").is_none());
    assert!(cb_json["session_id"].as_str().is_some());

    Ok(())
}

// ============================================================================
// 7. Trusted Proxy IP Resolution & Anti-Spoofing Tests
// ============================================================================

#[tokio::test]
async fn trusted_proxy_header_and_cidr_block_ip_spoofing() -> TestResult {
    // Case A: Direct exposure (no TRUSTED_PROXY_HEADER) -> spoofed headers ignored
    let direct_settings = Arc::new(Settings::load_from_env(base_env())?);
    let (direct_app, _, _, _, _, direct_rl, _) = build_test_app(direct_settings, None)?;

    let mut req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .header("CF-Connecting-IP", "1.2.3.4")
        .header("X-Forwarded-For", "5.6.7.8")
        .body(Body::empty())?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 10], 4321))));
    let _ = direct_app.oneshot(req).await?;
    let keys = direct_rl.seen_keys.read().await;
    assert!(
        keys.iter().any(|k| k == "http_rl:198.51.100.10"),
        "direct server must use socket IP, got {keys:?}"
    );

    // Case B: TRUSTED_PROXY_HEADER + TRUSTED_PROXY_CIDRS -> trusted peer uses header, untrusted peer ignored
    let mut proxy_env = base_env();
    proxy_env.insert(
        "KORGAN__SERVER__TRUSTED_PROXY_HEADER".to_owned(),
        "CF-Connecting-IP".to_owned(),
    );
    proxy_env.insert(
        "KORGAN__SERVER__TRUSTED_PROXY_CIDRS".to_owned(),
        "10.0.0.0/8".to_owned(),
    );
    let proxy_settings = Arc::new(Settings::load_from_env(proxy_env)?);
    let (proxy_app, _, _, _, _, proxy_rl, _) = build_test_app(proxy_settings, None)?;

    // Trusted proxy peer 10.1.2.3 -> honors CF-Connecting-IP
    let mut trusted_req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .header("CF-Connecting-IP", "203.0.113.42")
        .body(Body::empty())?;
    trusted_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 1, 2, 3], 443))));
    let _ = proxy_app.clone().oneshot(trusted_req).await?;

    // Untrusted peer 198.51.100.99 -> ignores spoofed CF-Connecting-IP
    let mut untrusted_req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .header("CF-Connecting-IP", "203.0.113.42")
        .body(Body::empty())?;
    untrusted_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 99], 5555))));
    let _ = proxy_app.oneshot(untrusted_req).await?;

    let proxy_keys = proxy_rl.seen_keys.read().await;
    assert!(proxy_keys.iter().any(|k| k == "http_rl:203.0.113.42"));
    assert!(proxy_keys.iter().any(|k| k == "http_rl:198.51.100.99"));

    // Keep unused import check happy if OAuthCallbackCommand is referenced
    let _ = std::any::type_name::<OAuthCallbackCommand>();

    Ok(())
}
