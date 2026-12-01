//! Superadmin bootstrap use case.

use std::sync::Arc;

use chrono::Utc;
use tokio::sync::Mutex;

use crate::application::error::AppError;
use crate::application::workers::EventBus;
use crate::domain::FieldViolation;
use crate::domain::entities::{AccountStatus, AuditEventStatus, AuditLog, User, UserRole};
use crate::domain::value_objects::{EmailAddress, RawPassword, RequestId, Username};
use crate::ports::repositories::UserRepository;
use crate::ports::services::PasswordHasher;

/// Use case to initialize the first superadmin user.
///
/// If an administrator already exists in the system, execution is rejected for security.
#[derive(Clone)]
pub struct BootstrapSuperadminUseCase {
    user_repo: Arc<dyn UserRepository>,
    password_hasher: Arc<dyn PasswordHasher>,
    event_bus: EventBus,
    bootstrap_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for BootstrapSuperadminUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapSuperadminUseCase").finish()
    }
}

impl BootstrapSuperadminUseCase {
    /// Creates a new [`BootstrapSuperadminUseCase`].
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        password_hasher: Arc<dyn PasswordHasher>,
        event_bus: EventBus,
    ) -> Self {
        Self {
            user_repo,
            password_hasher,
            event_bus,
            bootstrap_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Bootstraps the first superadmin user without a username.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Forbidden`] if an administrator already exists,
    /// [`AppError::Conflict`] if the email is already registered,
    /// or [`AppError::Validation`] if the email/password format is invalid.
    pub async fn execute(&self, email: &str, password: &str) -> Result<User, AppError> {
        self.execute_with_username(email, password, None).await
    }

    /// Bootstraps the first superadmin user with an optional username atomically.
    ///
    /// Serializes concurrent in-process callers via `bootstrap_lock` before Argon2id
    /// hashing and performs the `has_admin_user()` re-check plus `user_repo.create(&user)`
    /// inside a single audited `UnitOfWork` transaction.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Forbidden`] if an administrator already exists,
    /// [`AppError::Conflict`] if the email or username is already registered (or a
    /// concurrent bootstrap wins the database uniqueness constraint),
    /// or [`AppError::Validation`] if the email/password/username format is invalid.
    pub async fn execute_with_username(
        &self,
        email: &str,
        password: &str,
        username: Option<&str>,
    ) -> Result<User, AppError> {
        let email_addr = EmailAddress::parse(email)?;
        let username_vo = match username.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(Username::new(raw)?),
            None => None,
        };

        if password.trim().is_empty() {
            return Err(AppError::Validation(vec![FieldViolation::new(
                "password",
                "password cannot be empty",
            )]));
        }

        let raw_pw = RawPassword::new(password)?;

        // Serialize concurrent in-process bootstrap calls before Argon2id hashing.
        let _guard = self.bootstrap_lock.lock().await;

        // Security check: reject if any administrator already exists in the database
        if self.user_repo.has_admin_user().await? {
            return Err(AppError::Forbidden);
        }

        // Reject if email is already taken
        if self.user_repo.find_by_email(&email_addr).await?.is_some() {
            return Err(AppError::Conflict);
        }

        // Reject if optional username is already taken before hashing
        if let Some(ref uname) = username_vo
            && self.user_repo.find_by_username(uname).await?.is_some()
        {
            return Err(AppError::Conflict);
        }

        let password_hash = self.password_hasher.hash_password(&raw_pw).await?;

        let now = Utc::now();
        let mut user = User::with_password(email_addr, username_vo, password_hash);
        user.role = UserRole::Superadmin;
        user.status = AccountStatus::Active;
        user.email_verified_at = Some(now);
        user.created_at = now;
        user.updated_at = now;
        self.event_bus
            .audited(
                async {
                    if self.user_repo.has_admin_user().await? {
                        return Err(AppError::Forbidden);
                    }
                    self.user_repo.create(&user).await?;
                    Ok::<(), AppError>(())
                },
                AuditLog::new(
                    Some(user.id),
                    None,
                    Some("korgan-cli-bootstrap".to_string()),
                    RequestId::new(),
                    "bootstrap_superadmin",
                    AuditEventStatus::Success,
                    serde_json::json!({
                        "email": user.email.as_str(),
                        "username": user.username.as_ref().map(Username::as_str),
                        "role": user.role.as_str(),
                    }),
                ),
            )
            .await?;

        Ok(user)
    }
}
