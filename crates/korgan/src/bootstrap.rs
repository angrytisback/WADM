//! Composition root: builds every outbound adapter, wires the use cases and
//! returns a ready-to-serve [`AppState`] plus its background [`EventWorker`].
//!
//! This is the only place that knows both the concrete adapters and the
//! application layer; everything else depends on ports.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand::TryRng as _;
use rand::rngs::SysRng;
use secrecy::ExposeSecret;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::adapters::inbound::http::AppState;
use crate::adapters::outbound::crypto::{
    Aes256GcmCipher, Argon2PasswordHasher, Ed25519JwtService, Rfc6238TotpService, WebauthnRsAdapter,
};
use crate::adapters::outbound::hibp::{NoopHibpClient, ReqwestHibpClient};
use crate::adapters::outbound::mail::{ConsoleMailProvider, ResendMailProvider, SmtpMailProvider};
use crate::adapters::outbound::memory::{InMemoryRateLimiter, InMemoryTokenStore};
use crate::adapters::outbound::oauth::{
    AppleOAuthAdapter, GithubOAuthAdapter, GoogleOAuthAdapter, NoopOAuthProvider,
};
use crate::adapters::outbound::postgres::{
    PostgresAuditLogRepository, PostgresOAuthAccountRepository, PostgresPasskeyRepository,
    PostgresSessionRepository, PostgresUnitOfWork, PostgresUserRepository,
};
use crate::adapters::outbound::redis::{RedisRateLimiter, RedisTokenStore};
pub use crate::adapters::outbound::sqlite::{SQLITE_MIGRATOR, run_sqlite_migrations};
use crate::adapters::outbound::sqlite::{
    SqliteAuditLogRepository, SqliteDb, SqliteOAuthAccountRepository, SqlitePasskeyRepository,
    SqliteReadinessProbe, SqliteSessionRepository, SqliteUnitOfWork, SqliteUserRepository,
    build_sqlite_lazy_pool, build_sqlite_pool,
};
use crate::application::unit_of_work::UnitOfWork;
use crate::application::workers::{EventBus, EventWorker, MailTemplateEngine};
use crate::config::{MailProvider as ConfigMailProvider, Settings};
use crate::domain::entities::OAuthProvider;
use crate::ports::cache::{RateLimiterPort, ReadinessProbe, TokenStore};
use crate::ports::repositories::{
    AuditLogRepository, AuditOutbox, OAuthAccountRepository, PasskeyRepository, SessionRepository,
    UserRepository,
};
use crate::ports::services::{
    HibpClient, MailProvider, OAuthProviderPort, PasswordHasher, SecretCipher, TokenSigner,
    TotpService, WebAuthnService,
};

/// File name for persisted Ed25519 PKCS#8 PEM private key in WADM data dir.
pub const PERSISTED_ED25519_KEY_FILE: &str = ".korgan_ed25519.pem";
/// File name for persisted Base64 AES-256 master key in WADM data dir.
pub const PERSISTED_AES_KEY_FILE: &str = ".korgan_aes_master_key";
const AES_256_KEY_BYTES: usize = 32;

/// SQL migrations embedded into the binary at compile time.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Applies all pending embedded PostgreSQL migrations.
///
/// `sqlx` holds a PostgreSQL advisory lock while migrating, so several
/// replicas starting at the same time serialize safely: one applies the
/// migrations, the others find nothing left to do.
///
/// # Errors
///
/// Returns an error if the database is unreachable, a migration fails, or an
/// already-applied migration was modified.
pub async fn run_migrations(pool: &sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    MIGRATOR.run(pool).await
}

/// Structured fail-closed startup error raised when an adapter or provider
/// cannot be safely initialized (never silently falls back to a dummy/console adapter).
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// Selected mail provider is not implemented.
    #[error("unsupported mail provider '{provider}': {reason}")]
    UnsupportedMailProvider {
        provider: &'static str,
        reason: &'static str,
    },
    /// Required mail provider configuration is missing.
    #[error("incomplete mail configuration for provider '{provider}': missing {missing}")]
    MissingMailConfiguration {
        provider: &'static str,
        missing: &'static str,
    },
    /// Required OAuth2 provider configuration is missing while enabled.
    #[error("incomplete OAuth configuration for enabled provider '{provider}': missing {missing}")]
    MissingOAuthConfiguration {
        provider: &'static str,
        missing: &'static str,
    },
    /// Invalid retired Ed25519 verifying key configuration.
    #[error("invalid retired Ed25519 public key configuration: {0}")]
    InvalidPreviousKeys(String),
    /// Mismatched or unsupported database/cache URL pair.
    #[error(
        "invalid storage backend combination: database '{database_scheme}' cannot be paired with cache '{redis_scheme}'"
    )]
    InvalidStorageBackendPair {
        database_scheme: String,
        redis_scheme: String,
    },
    /// Corrupted or unreadable persisted key material on disk (fail-closed).
    #[error("persisted cryptographic key error: {0}")]
    PersistedKeyError(String),
}

/// Boxed error returned while assembling the application.
pub type BootError = Box<dyn std::error::Error + Send + Sync>;

/// Generates a fresh Ed25519 private key encoded as PKCS#8 PEM.
///
/// # Errors
///
/// Returns an error if PKCS#8 PEM serialization fails.
pub fn generate_ed25519_pkcs8_pem() -> Result<Zeroizing<String>, BootError> {
    let mut rng = rand::rng();
    let signing_key = SigningKey::generate(&mut rng);
    let pem = signing_key
        .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .map_err(|e| {
            BootstrapError::PersistedKeyError(format!("failed to encode Ed25519 PEM: {e}"))
        })?;
    Ok(pem)
}

/// Generates a fresh 256-bit AES-GCM master key encoded as standard Base64.
///
/// # Errors
///
/// Returns an error if the OS cryptographic RNG fails.
pub fn generate_aes_master_key_base64() -> Result<Zeroizing<String>, BootError> {
    let mut key = Zeroizing::new([0u8; AES_256_KEY_BYTES]);
    SysRng
        .try_fill_bytes(&mut *key)
        .map_err(|e| BootstrapError::PersistedKeyError(format!("OS RNG failure: {e}")))?;
    Ok(Zeroizing::new(BASE64_STANDARD.encode(*key)))
}

fn validate_ed25519_pem(pem: &str) -> Result<(), BootError> {
    SigningKey::from_pkcs8_pem(pem).map_err(|e| {
        Box::new(BootstrapError::PersistedKeyError(format!(
            "corrupted Ed25519 PKCS#8 PEM key file: {e}"
        ))) as BootError
    })?;
    Ok(())
}

fn validate_aes_key_base64(raw: &str) -> Result<(), BootError> {
    let decoded = Zeroizing::new(BASE64_STANDARD.decode(raw.trim()).map_err(|e| {
        Box::new(BootstrapError::PersistedKeyError(format!(
            "corrupted AES master key base64: {e}"
        ))) as BootError
    })?);
    if decoded.len() != AES_256_KEY_BYTES {
        return Err(Box::new(BootstrapError::PersistedKeyError(format!(
            "corrupted AES master key length: expected {AES_256_KEY_BYTES} bytes, got {}",
            decoded.len()
        ))));
    }
    Ok(())
}

fn enforce_key_file_permissions(path: &Path) -> Result<(), BootError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = std::fs::metadata(path)?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format!("{mode:04o}"),
                "tightening key file permissions to 0600"
            );
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn persist_or_load_key<F, V>(
    target_path: &Path,
    file_label: &str,
    generator: F,
    validator: V,
) -> Result<Zeroizing<String>, BootError>
where
    F: FnOnce() -> Result<Zeroizing<String>, BootError>,
    V: Fn(&str) -> Result<(), BootError>,
{
    match std::fs::read_to_string(target_path) {
        Ok(raw) => {
            let trimmed = Zeroizing::new(raw.trim().to_owned());
            if trimmed.is_empty() {
                return Err(Box::new(BootstrapError::PersistedKeyError(format!(
                    "{} at '{}' is empty",
                    file_label,
                    target_path.display()
                ))));
            }
            validator(&trimmed)?;
            enforce_key_file_permissions(target_path)?;
            return Ok(trimmed);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(Box::new(BootstrapError::PersistedKeyError(format!(
                "failed to read {} at '{}': {err}",
                file_label,
                target_path.display()
            ))));
        }
    }

    let parent = target_path.parent().ok_or_else(|| {
        BootstrapError::PersistedKeyError(format!(
            "key path '{}' has no parent directory",
            target_path.display()
        ))
    })?;
    std::fs::create_dir_all(parent)?;

    let generated = Zeroizing::new(generator()?.trim().to_owned());
    validator(&generated)?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("korgan_key");
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));

    let write_res: Result<(), BootError> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(generated.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    match std::fs::hard_link(&tmp_path, target_path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp_path);
            Ok(generated)
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp_path);
            let existing = Zeroizing::new(std::fs::read_to_string(target_path)?.trim().to_owned());
            if existing.is_empty() {
                return Err(Box::new(BootstrapError::PersistedKeyError(format!(
                    "{} at '{}' is empty",
                    file_label,
                    target_path.display()
                ))));
            }
            validator(&existing)?;
            enforce_key_file_permissions(target_path)?;
            Ok(existing)
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(Box::new(err))
        }
    }
}

/// Ensures the Ed25519 PKCS#8 PEM signing key exists in `data_dir` (`.korgan_ed25519.pem`)
/// with `0o600` permissions, failing closed if an existing key file is corrupted.
///
/// # Errors
///
/// Returns an error if the file cannot be read/created or existing key material is invalid.
pub fn ensure_persisted_ed25519_key(data_dir: &Path) -> Result<Zeroizing<String>, BootError> {
    persist_or_load_key(
        &data_dir.join(PERSISTED_ED25519_KEY_FILE),
        "Ed25519 signing key",
        generate_ed25519_pkcs8_pem,
        validate_ed25519_pem,
    )
}

/// Ensures the AES-256 master key exists in `data_dir` (`.korgan_aes_master_key`)
/// with `0o600` permissions, failing closed if an existing key file is corrupted.
///
/// # Errors
///
/// Returns an error if the file cannot be read/created or existing key material is invalid.
pub fn ensure_persisted_aes_key(data_dir: &Path) -> Result<Zeroizing<String>, BootError> {
    persist_or_load_key(
        &data_dir.join(PERSISTED_AES_KEY_FILE),
        "AES-256 master key",
        generate_aes_master_key_base64,
        validate_aes_key_base64,
    )
}

/// Ensures both `.korgan_ed25519.pem` and `.korgan_aes_master_key` exist under `data_dir`
/// with `0o600` permissions, returning `(ed25519_pkcs8_pem, aes_master_key_base64)`.
///
/// Fails closed if either existing file is empty or corrupted (never overwrites).
///
/// # Errors
///
/// Returns an error if key generation, disk I/O, or existing-key validation fails.
pub fn ensure_persisted_keys(
    data_dir: &Path,
) -> Result<(Zeroizing<String>, Zeroizing<String>), BootError> {
    let pem = ensure_persisted_ed25519_key(data_dir)?;
    let aes = ensure_persisted_aes_key(data_dir)?;
    Ok((pem, aes))
}

struct SharedServices {
    password_hasher: Arc<dyn PasswordHasher>,
    token_signer: Arc<dyn TokenSigner>,
    secret_cipher: Arc<dyn SecretCipher>,
    totp_service: Arc<dyn TotpService>,
    hibp_client: Arc<dyn HibpClient>,
    mail_provider: Arc<dyn MailProvider>,
    google_oauth: Arc<dyn OAuthProviderPort>,
    github_oauth: Arc<dyn OAuthProviderPort>,
    apple_oauth: Option<Arc<dyn OAuthProviderPort>>,
    webauthn_service: Arc<dyn WebAuthnService>,
}

fn build_shared_services(settings: &Settings) -> Result<SharedServices, BootError> {
    let password_hasher: Arc<dyn PasswordHasher> =
        Arc::new(Argon2PasswordHasher::new_with_concurrency(
            settings.crypto.argon2_memory_kib,
            settings.crypto.argon2_iterations,
            settings.crypto.argon2_parallelism,
            settings.crypto.argon2_max_concurrency,
        )?);

    let mut jwt_service = Ed25519JwtService::from_pkcs8_pem(
        settings.crypto.normalized_ed25519_pem().expose_secret(),
        Some(settings.crypto.ed25519_key_id.clone()),
    )?;
    let retired_ttl = chrono::Duration::seconds(
        i64::try_from(settings.crypto.retired_key_max_ttl_secs).unwrap_or(7 * 24 * 3600),
    );
    let max_retired_expires_at = chrono::Utc::now() + retired_ttl;
    for (kid, verifying_key, expires_at) in settings
        .crypto
        .decode_previous_ed25519_public_keys()
        .map_err(BootstrapError::InvalidPreviousKeys)?
    {
        let effective_expires_at =
            expires_at.map_or(max_retired_expires_at, |ts| ts.min(max_retired_expires_at));
        jwt_service.add_verifying_key_with_expiry(kid, verifying_key, effective_expires_at);
    }
    let token_signer: Arc<dyn TokenSigner> = Arc::new(jwt_service);

    let secret_cipher: Arc<dyn SecretCipher> = Arc::new(Aes256GcmCipher::from_base64(
        settings.crypto.aes_master_key.expose_secret(),
    )?);

    let totp_service: Arc<dyn TotpService> = Arc::new(Rfc6238TotpService::new());

    // External Services (HIBP & Mail & OAuth) — strictly fail-closed, zero silent fallbacks
    if settings.hibp.enabled && settings.hibp.fail_open && settings.is_production() {
        tracing::warn!(
            "hibp.fail_open is enabled in production: breached-password screening is skipped \
             whenever the HIBP API is unreachable (NIST SP 800-63B weakening)"
        );
    }
    let hibp_client: Arc<dyn HibpClient> = if settings.hibp.enabled {
        Arc::new(ReqwestHibpClient::with_options(
            settings.hibp.api_url.clone(),
            Duration::from_secs(settings.hibp.timeout_secs),
            settings.hibp.fail_open,
        )?)
    } else {
        Arc::new(NoopHibpClient)
    };

    let mail_provider: Arc<dyn MailProvider> = match settings.mail.provider {
        ConfigMailProvider::Console => {
            if settings.is_production() {
                return Err(Box::new(BootstrapError::UnsupportedMailProvider {
                    provider: "console",
                    reason: "console mail provider is forbidden in production",
                }));
            }
            Arc::new(ConsoleMailProvider::new(settings.mail.from_address.clone()))
        }
        ConfigMailProvider::Smtp => Arc::new(SmtpMailProvider::new(
            &settings.mail.from_address,
            &settings.mail.smtp,
        )?),
        ConfigMailProvider::Resend => {
            let api_key = settings
                .mail
                .resend
                .api_key
                .as_ref()
                .filter(|k| !k.expose_secret().trim().is_empty())
                .ok_or(BootstrapError::MissingMailConfiguration {
                    provider: "resend",
                    missing: "mail.resend.api_key",
                })?;
            Arc::new(ResendMailProvider::with_api_url(
                settings.mail.from_address.clone(),
                settings.mail.resend.api_url.clone(),
                api_key.clone(),
            )?)
        }
        ConfigMailProvider::Ses => {
            return Err(Box::new(BootstrapError::UnsupportedMailProvider {
                provider: "ses",
                reason: "Amazon SES adapter is not implemented; configure 'smtp' or 'resend'",
            }));
        }
    };

    let google_oauth: Arc<dyn OAuthProviderPort> = if settings.oauth.google.enabled {
        let client_id = settings
            .oauth
            .google
            .client_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "google",
                missing: "oauth.google.client_id",
            })?;
        let client_secret = settings
            .oauth
            .google
            .client_secret
            .as_ref()
            .filter(|s| !s.expose_secret().trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "google",
                missing: "oauth.google.client_secret",
            })?;
        let redirect_uri = settings
            .oauth
            .google
            .redirect_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "google",
                missing: "oauth.google.redirect_uri",
            })?;
        Arc::new(GoogleOAuthAdapter::new(
            client_id.to_owned(),
            client_secret.clone(),
            redirect_uri.to_owned(),
        )?)
    } else {
        Arc::new(NoopOAuthProvider::new(OAuthProvider::Google))
    };

    let github_oauth: Arc<dyn OAuthProviderPort> = if settings.oauth.github.enabled {
        let client_id = settings
            .oauth
            .github
            .client_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "github",
                missing: "oauth.github.client_id",
            })?;
        let client_secret = settings
            .oauth
            .github
            .client_secret
            .as_ref()
            .filter(|s| !s.expose_secret().trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "github",
                missing: "oauth.github.client_secret",
            })?;
        let redirect_uri = settings
            .oauth
            .github
            .redirect_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "github",
                missing: "oauth.github.redirect_uri",
            })?;
        Arc::new(GithubOAuthAdapter::new(
            client_id.to_owned(),
            client_secret.clone(),
            redirect_uri.to_owned(),
        )?)
    } else {
        Arc::new(NoopOAuthProvider::new(OAuthProvider::GitHub))
    };

    let apple_oauth: Option<Arc<dyn OAuthProviderPort>> = if settings.oauth.apple.enabled {
        let client_id = settings
            .oauth
            .apple
            .client_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.client_id",
            })?;
        let team_id = settings
            .oauth
            .apple
            .team_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.team_id",
            })?;
        let key_id = settings
            .oauth
            .apple
            .key_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.key_id",
            })?;
        let private_key_pem = settings
            .oauth
            .apple
            .normalized_private_key_pem()
            .filter(|s| !s.expose_secret().trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.private_key_pem",
            })?;
        let redirect_uri = settings
            .oauth
            .apple
            .redirect_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.redirect_uri",
            })?;
        Some(Arc::new(AppleOAuthAdapter::new(
            client_id.to_owned(),
            team_id.to_owned(),
            key_id.to_owned(),
            &private_key_pem,
            redirect_uri.to_owned(),
        )?))
    } else {
        Some(Arc::new(NoopOAuthProvider::new(OAuthProvider::Apple)))
    };

    let webauthn_origins = settings.webauthn.effective_origins();
    let webauthn_service: Arc<dyn WebAuthnService> = Arc::new(WebauthnRsAdapter::new_with_origins(
        &settings.webauthn.rp_id,
        &webauthn_origins,
    )?);

    Ok(SharedServices {
        password_hasher,
        token_signer,
        secret_cipher,
        totp_service,
        hibp_client,
        mail_provider,
        google_oauth,
        github_oauth,
        apple_oauth,
        webauthn_service,
    })
}

fn build_event_bus_and_worker(
    settings: &Settings,
    mail_provider: Arc<dyn MailProvider>,
    audit_repo: Arc<dyn AuditLogRepository>,
    audit_outbox: Arc<dyn AuditOutbox>,
    unit_of_work: Arc<dyn UnitOfWork>,
) -> (EventBus, EventWorker) {
    let (event_bus, event_rx) = EventBus::new(settings.workers.event_queue_capacity);
    let event_bus = event_bus
        .with_audit_outbox(audit_outbox.clone())
        .with_unit_of_work(unit_of_work);
    let mail_templates = MailTemplateEngine::new(
        settings.mail.app_name.clone(),
        settings.mail.support_email.clone(),
        &settings.mail.default_locale,
        settings.mail.template_dir.as_ref().map(PathBuf::from),
    );
    let event_worker = EventWorker::new(
        event_rx,
        mail_provider,
        audit_repo,
        settings.server.public_base_url.clone(),
    )
    .with_templates(mail_templates)
    .with_mail_ttls(
        settings.auth.email_verification_ttl_secs,
        settings.auth.password_reset_ttl_secs,
    )
    .with_audit_outbox(
        audit_outbox,
        event_bus.audit_outbox_wake(),
        settings.workers.audit_outbox_batch_size,
        Duration::from_millis(settings.workers.audit_outbox_poll_ms),
    );

    (event_bus, event_worker)
}

fn assemble_sqlite_state(
    settings: Arc<Settings>,
    sqlite_pool: sqlx::SqlitePool,
) -> Result<(AppState, EventWorker), BootError> {
    let db = SqliteDb::new(sqlite_pool.clone());

    let user_repo: Arc<dyn UserRepository> = Arc::new(SqliteUserRepository::new(db.clone()));
    let session_repo: Arc<dyn SessionRepository> =
        Arc::new(SqliteSessionRepository::new(db.clone()));
    let audit_repo_concrete = Arc::new(SqliteAuditLogRepository::new(db.clone()));
    let audit_repo: Arc<dyn AuditLogRepository> = audit_repo_concrete.clone();
    let audit_outbox: Arc<dyn AuditOutbox> = audit_repo_concrete;
    let oauth_account_repo: Arc<dyn OAuthAccountRepository> =
        Arc::new(SqliteOAuthAccountRepository::new(db.clone()));
    let passkey_repo: Arc<dyn PasskeyRepository> =
        Arc::new(SqlitePasskeyRepository::new(db.clone()));
    let unit_of_work: Arc<dyn UnitOfWork> = Arc::new(SqliteUnitOfWork::new(db));

    let token_store: Arc<dyn TokenStore> = Arc::new(InMemoryTokenStore::new());
    let rate_limiter: Arc<dyn RateLimiterPort> = Arc::new(InMemoryRateLimiter::new());
    let readiness_probe: Arc<dyn ReadinessProbe> =
        Arc::new(SqliteReadinessProbe::new(sqlite_pool.clone()));

    let services = build_shared_services(&settings)?;
    let (event_bus, event_worker) = build_event_bus_and_worker(
        &settings,
        services.mail_provider.clone(),
        audit_repo.clone(),
        audit_outbox,
        unit_of_work,
    );

    let state = AppState::with_all_ports_internal(
        settings,
        user_repo,
        session_repo,
        audit_repo,
        oauth_account_repo,
        passkey_repo,
        token_store,
        rate_limiter,
        services.password_hasher,
        services.token_signer,
        services.secret_cipher,
        services.totp_service,
        services.hibp_client,
        services.mail_provider,
        services.google_oauth,
        services.github_oauth,
        services.apple_oauth,
        services.webauthn_service,
        event_bus,
        None,
        None,
        Some(sqlite_pool),
        readiness_probe,
    );

    Ok((state, event_worker))
}

/// Initializes an embedded SQLite + in-memory cache [`AppState`] and [`EventWorker`],
/// applying embedded SQLite migrations when `settings.database.run_migrations` is enabled.
///
/// # Errors
///
/// Returns an error if SQLite cannot be opened/migrated or cryptographic configuration is invalid.
pub async fn build_sqlite_state(
    settings: Arc<Settings>,
    sqlite_path: &Path,
) -> Result<(AppState, EventWorker), BootError> {
    let acquire_timeout = Duration::from_secs(settings.database.acquire_timeout_secs);
    let sqlite_pool = build_sqlite_pool(
        sqlite_path,
        settings.database.max_connections,
        acquire_timeout,
    )
    .await?;

    if settings.database.run_migrations {
        run_sqlite_migrations(&sqlite_pool).await?;
    }

    assemble_sqlite_state(settings, sqlite_pool)
}

/// Creates a complete [`AppState`] and background [`EventWorker`] from validated configuration.
///
/// Dispatches between PostgreSQL + Redis/Valkey (`postgres://` / `postgresql://` + `redis://` / `rediss://`)
/// and embedded SQLite + in-memory cache (`sqlite://` + `memory://`). Connection pools are created lazily,
/// permitting initialization in test and offline environments where live databases are not running.
///
/// # Errors
///
/// Returns an error if the storage backend pair is invalid/mismatched or cryptographic key material cannot be parsed.
pub fn build_state(settings: Arc<Settings>) -> Result<(AppState, EventWorker), BootError> {
    let db_url = settings.database.url.expose_secret();
    let redis_url = settings.redis.url.expose_secret();

    let is_sqlite = db_url.starts_with("sqlite://");
    let is_pg = db_url.starts_with("postgres://") || db_url.starts_with("postgresql://");
    let is_memory = redis_url.starts_with("memory://");
    let is_redis = redis_url.starts_with("redis://") || redis_url.starts_with("rediss://");

    if is_sqlite && is_memory {
        let raw_path = db_url.strip_prefix("sqlite://").unwrap_or_default().trim();
        if raw_path.is_empty() {
            return Err(Box::new(BootstrapError::InvalidStorageBackendPair {
                database_scheme: "sqlite:// (empty)".to_owned(),
                redis_scheme: "memory://".to_owned(),
            }));
        }
        let sqlite_pool = build_sqlite_lazy_pool(
            Path::new(raw_path),
            settings.database.max_connections,
            Duration::from_secs(settings.database.acquire_timeout_secs),
        );
        return assemble_sqlite_state(settings, sqlite_pool);
    }

    if !(is_pg && is_redis) {
        return Err(Box::new(BootstrapError::InvalidStorageBackendPair {
            database_scheme: db_url.split("://").next().unwrap_or("unknown").to_owned(),
            redis_scheme: redis_url
                .split("://")
                .next()
                .unwrap_or("unknown")
                .to_owned(),
        }));
    }

    // 1. Database & Cache Pools
    let pg_pool = build_pg_pool(&settings)?;
    let redis_pool = build_redis_pool(&settings)?;

    // 2. Repositories
    let user_repo: Arc<dyn UserRepository> = Arc::new(PostgresUserRepository::new(pg_pool.clone()));
    let session_repo: Arc<dyn SessionRepository> =
        Arc::new(PostgresSessionRepository::new(pg_pool.clone()));
    let audit_repo_concrete = Arc::new(PostgresAuditLogRepository::new(pg_pool.clone()));
    let audit_repo: Arc<dyn AuditLogRepository> = audit_repo_concrete.clone();
    let audit_outbox: Arc<dyn AuditOutbox> = audit_repo_concrete;
    let oauth_account_repo: Arc<dyn OAuthAccountRepository> =
        Arc::new(PostgresOAuthAccountRepository::new(pg_pool.clone()));
    let passkey_repo: Arc<dyn PasskeyRepository> =
        Arc::new(PostgresPasskeyRepository::new(pg_pool.clone()));
    let unit_of_work: Arc<dyn UnitOfWork> = Arc::new(PostgresUnitOfWork::new(pg_pool.clone()));

    // 3. Cache & Rate Limiting
    let token_store: Arc<dyn TokenStore> = Arc::new(RedisTokenStore::new(
        redis_pool.clone(),
        settings.redis.key_prefix.clone(),
    ));
    let rate_limiter: Arc<dyn RateLimiterPort> = Arc::new(RedisRateLimiter::new(
        redis_pool.clone(),
        settings.redis.key_prefix.clone(),
    ));

    // 4. Shared Crypto & External Services + EventBus/Worker
    let services = build_shared_services(&settings)?;
    let (event_bus, event_worker) = build_event_bus_and_worker(
        &settings,
        services.mail_provider.clone(),
        audit_repo.clone(),
        audit_outbox,
        unit_of_work,
    );

    let state = AppState::with_all_ports(
        settings,
        user_repo,
        session_repo,
        audit_repo,
        oauth_account_repo,
        passkey_repo,
        token_store,
        rate_limiter,
        services.password_hasher,
        services.token_signer,
        services.secret_cipher,
        services.totp_service,
        services.hibp_client,
        services.mail_provider,
        services.google_oauth,
        services.github_oauth,
        services.apple_oauth,
        services.webauthn_service,
        event_bus,
        pg_pool,
        redis_pool,
    );

    Ok((state, event_worker))
}

/// Builds the lazy PostgreSQL pool from validated settings.
///
/// Honors every pool-related key: size bounds, acquire/idle timeouts and the
/// server-side `statement_timeout`.
pub fn build_pg_pool(settings: &Settings) -> Result<sqlx::PgPool, BootError> {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

    let db = &settings.database;
    let mut options: PgConnectOptions = db.url.expose_secret().parse()?;
    if db.statement_timeout_secs > 0 {
        let millis = db.statement_timeout_secs.saturating_mul(1_000);
        options = options.options([("statement_timeout", millis.to_string())]);
    }

    Ok(PgPoolOptions::new()
        .max_connections(db.max_connections)
        .min_connections(db.min_connections)
        .acquire_timeout(Duration::from_secs(db.acquire_timeout_secs))
        .idle_timeout(Duration::from_secs(db.idle_timeout_secs))
        .connect_lazy_with(options))
}

/// Builds the Redis pool with a bounded size and bounded waits, so a Redis
/// stall fails fast (fail-closed) instead of queueing requests indefinitely.
pub fn build_redis_pool(settings: &Settings) -> Result<deadpool_redis::Pool, BootError> {
    let redis = &settings.redis;
    let wait = Some(Duration::from_secs(redis.connect_timeout_secs));

    let mut config = deadpool_redis::Config::from_url(redis.url.expose_secret());
    let mut pool_config = deadpool_redis::PoolConfig::new(redis.pool_size);
    pool_config.timeouts = deadpool_redis::Timeouts {
        wait,
        create: wait,
        recycle: wait,
    };
    config.pool = Some(pool_config);

    Ok(config.create_pool(Some(deadpool_redis::Runtime::Tokio1))?)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn settings(extra: &[(&str, &str)]) -> Result<Settings, Box<dyn std::error::Error>> {
        let mut env = HashMap::from([
            ("DATABASE_URL".to_owned(), "postgres://u:p@localhost:5432/db".to_owned()),
            ("REDIS_URL".to_owned(), "redis://localhost:6379".to_owned()),
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIFSBy32VLsvjiPTGXm9ph2VZP5r6FjDhPLO303Qtn3P7\n-----END PRIVATE KEY-----".to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                "EoX9enVeNrsuJbH6JMOBqg7qEq9/41ceeI0Q6S4lyAA=".to_owned(),
            ),
        ]);
        env.extend(
            extra
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        Ok(Settings::load_from_env(env)?)
    }

    #[tokio::test]
    async fn pg_pool_honors_configured_bounds_and_timeouts() -> TestResult {
        let settings = settings(&[
            ("KORGAN__DATABASE__MAX_CONNECTIONS", "7"),
            ("KORGAN__DATABASE__MIN_CONNECTIONS", "1"),
            ("KORGAN__DATABASE__ACQUIRE_TIMEOUT_SECS", "3"),
            ("KORGAN__DATABASE__IDLE_TIMEOUT_SECS", "42"),
        ])?;
        let pool = build_pg_pool(&settings).map_err(|e| e.to_string())?;
        let options = pool.options();
        assert_eq!(options.get_max_connections(), 7);
        assert_eq!(options.get_min_connections(), 1);
        assert_eq!(options.get_acquire_timeout(), Duration::from_secs(3));
        assert_eq!(options.get_idle_timeout(), Some(Duration::from_secs(42)));
        Ok(())
    }

    #[tokio::test]
    async fn redis_pool_honors_configured_size_and_timeouts() -> TestResult {
        let settings = settings(&[
            ("KORGAN__REDIS__POOL_SIZE", "5"),
            ("KORGAN__REDIS__CONNECT_TIMEOUT_SECS", "2"),
        ])?;
        let pool = build_redis_pool(&settings).map_err(|e| e.to_string())?;
        assert_eq!(pool.status().max_size, 5);
        let timeouts = pool.timeouts();
        assert_eq!(timeouts.wait, Some(Duration::from_secs(2)));
        assert_eq!(timeouts.create, Some(Duration::from_secs(2)));
        assert_eq!(timeouts.recycle, Some(Duration::from_secs(2)));
        Ok(())
    }

    #[tokio::test]
    async fn build_sqlite_state_runs_migrations_and_passes_readiness() -> TestResult {
        let dir = std::env::temp_dir().join(format!("korgan_boot_test_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir)?;
        let (pem, aes) = ensure_persisted_keys(&dir).map_err(|e| e.to_string())?;
        let db_path = dir.join("korgan.db");

        let db_url = format!("sqlite://{}", db_path.display());
        let s = Arc::new(settings(&[
            ("DATABASE_URL", &db_url),
            ("REDIS_URL", "memory://in-process"),
            ("KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM", pem.as_str()),
            ("KORGAN__CRYPTO__AES_MASTER_KEY", aes.as_str()),
        ])?);

        let (state, mut worker) = build_sqlite_state(s, &db_path)
            .await
            .map_err(|e| e.to_string())?;
        assert!(state.is_sqlite_backend());
        assert!(state.pg_pool.is_none());
        assert!(state.sqlite_pool.is_some());
        state.check_readiness().await.map_err(|e| e.to_string())?;
        worker.drain().await;

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn ensure_persisted_keys_creates_0600_is_idempotent_and_fails_closed_on_corruption()
    -> TestResult {
        let dir = std::env::temp_dir().join(format!("korgan_keys_test_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir)?;

        let (pem1, aes1) = ensure_persisted_keys(&dir).map_err(|e| e.to_string())?;
        validate_ed25519_pem(&pem1).map_err(|e| e.to_string())?;
        validate_aes_key_base64(&aes1).map_err(|e| e.to_string())?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let pem_mode = std::fs::metadata(dir.join(PERSISTED_ED25519_KEY_FILE))?
                .permissions()
                .mode()
                & 0o777;
            let aes_mode = std::fs::metadata(dir.join(PERSISTED_AES_KEY_FILE))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(pem_mode, 0o600);
            assert_eq!(aes_mode, 0o600);
        }

        // Idempotent reload returns identical keys.
        let (pem2, aes2) = ensure_persisted_keys(&dir).map_err(|e| e.to_string())?;
        assert_eq!(pem1.as_str(), pem2.as_str());
        assert_eq!(aes1.as_str(), aes2.as_str());

        // Corrupted key file fails closed and is NOT overwritten.
        std::fs::write(dir.join(PERSISTED_AES_KEY_FILE), "not-valid-base64!")?;
        let corrupted = ensure_persisted_keys(&dir);
        assert!(corrupted.is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join(PERSISTED_AES_KEY_FILE))?,
            "not-valid-base64!"
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
