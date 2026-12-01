//! WADM-aligned configuration, data directory resolution, key persistence, and
//! dual-backend detection for the embedded Korgan IAM engine.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Storage backend mode selected for Korgan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendMode {
    /// Zero-external-dependency mode: embedded SQLite (`korgan.db`) + in-process memory cache.
    SqliteMemory {
        /// Path to the Korgan SQLite database file (or `:memory:`).
        db_path: PathBuf,
    },
    /// External scale mode: PostgreSQL + Redis/Valkey.
    PostgresRedis,
}

/// Validated Korgan bootstrap configuration paired with its resolved backend mode and data dir.
#[derive(Debug, Clone)]
pub struct KorganBootstrapConfig {
    /// Validated Korgan settings.
    pub settings: Arc<::korgan::config::Settings>,
    /// Selected storage backend mode.
    pub backend_mode: BackendMode,
    /// Resolved WADM data directory holding `korgan.db` and persisted keys.
    pub data_dir: PathBuf,
}

/// Errors produced while assembling Korgan configuration inside WADM.
#[derive(Debug)]
pub enum KorganConfigError {
    /// Only one of `DATABASE_URL` / `REDIS_URL` was supplied for external scale mode.
    PartialExternalConfig(&'static str),

    /// An incompatible or unsupported storage URL pair was configured.
    InvalidBackendPair {
        database_url: String,
        redis_url: String,
    },

    /// Persisting or loading cryptographic key material failed.
    KeyPersistence(String),

    /// Korgan configuration parsing or validation failed.
    Settings(::korgan::config::ConfigError),
}

impl fmt::Display for KorganConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PartialExternalConfig(detail) => write!(
                f,
                "incomplete external storage configuration: {detail}; configure both DATABASE_URL (postgres://) and REDIS_URL (redis://), or leave both unset for embedded SQLite+Memory mode"
            ),
            Self::InvalidBackendPair {
                database_url,
                redis_url,
            } => write!(
                f,
                "invalid storage backend pair: database='{database_url}', redis='{redis_url}'"
            ),
            Self::KeyPersistence(msg) => {
                write!(f, "failed to initialize persisted Korgan keys: {msg}")
            }
            Self::Settings(err) => write!(f, "invalid Korgan configuration: {err}"),
        }
    }
}

impl std::error::Error for KorganConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Settings(err) => Some(err),
            Self::PartialExternalConfig(_)
            | Self::InvalidBackendPair { .. }
            | Self::KeyPersistence(_) => None,
        }
    }
}

impl From<::korgan::config::ConfigError> for KorganConfigError {
    fn from(err: ::korgan::config::ConfigError) -> Self {
        Self::Settings(err)
    }
}

/// Resolves the WADM data directory matching `get_wadm_db_path()`:
/// `$WADM_DATA_DIR` -> `/var/lib/wadm` (if existing & writable) -> `./data`.
#[must_use]
pub fn resolve_data_dir() -> PathBuf {
    let env_val = std::env::var("WADM_DATA_DIR").ok();
    resolve_data_dir_with_override(env_val.as_deref())
}

pub(crate) fn resolve_data_dir_with_override(wadm_data_dir: Option<&str>) -> PathBuf {
    if let Some(raw) = wadm_data_dir {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let _ = std::fs::create_dir_all(&p);
            return p;
        }
    }

    let system_dir = Path::new("/var/lib/wadm");
    if system_dir.exists() && std::fs::create_dir_all(system_dir).is_ok() {
        return system_dir.to_path_buf();
    }

    let local_dir = std::env::current_dir().unwrap_or_default().join("data");
    let _ = std::fs::create_dir_all(&local_dir);
    local_dir
}

/// Returns the isolated Korgan SQLite database path inside `data_dir` (`korgan.db`),
/// kept separate from `wadm.db` to prevent WAL writer lock contention.
#[must_use]
pub fn korgan_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("korgan.db")
}

fn first_non_empty<'a>(env: &'a HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        env.get(*k)
            .map(String::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    })
}

fn has_any_non_empty(env: &HashMap<String, String>, keys: &[&str]) -> bool {
    first_non_empty(env, keys).is_some()
}

fn set_default_if_missing(env: &mut HashMap<String, String>, aliases: &[&str], value: String) {
    if !has_any_non_empty(env, aliases) {
        if let Some(canonical) = aliases.first() {
            env.insert((*canonical).to_owned(), value);
        }
    }
}

/// Loads and validates Korgan configuration using the process environment and `data_dir`.
///
/// # Errors
///
/// Returns [`KorganConfigError`] if storage configuration is partial/mismatched,
/// persisted keys are corrupted, or Korgan's `Settings` validation fails.
pub fn load_korgan_bootstrap_config(
    data_dir: PathBuf,
) -> Result<KorganBootstrapConfig, KorganConfigError> {
    let env: HashMap<String, String> = std::env::vars().collect();
    load_korgan_bootstrap_config_from_env(data_dir, env)
}

/// Loads and validates Korgan configuration from an explicit environment map and `data_dir`.
///
/// # Errors
///
/// Returns [`KorganConfigError`] if storage configuration is partial/mismatched,
/// persisted keys are corrupted, or Korgan's `Settings` validation fails.
pub fn load_korgan_bootstrap_config_from_env(
    data_dir: PathBuf,
    mut env: HashMap<String, String>,
) -> Result<KorganBootstrapConfig, KorganConfigError> {
    let _ = std::fs::create_dir_all(&data_dir);

    let db_url_opt =
        first_non_empty(&env, &["KORGAN__DATABASE__URL", "DATABASE_URL"]).map(ToOwned::to_owned);
    let redis_url_opt =
        first_non_empty(&env, &["KORGAN__REDIS__URL", "REDIS_URL"]).map(ToOwned::to_owned);

    let backend_mode = match (db_url_opt, redis_url_opt) {
        (None, None) => {
            let db_path = korgan_db_path(&data_dir);
            env.insert(
                "KORGAN__DATABASE__URL".to_owned(),
                format!("sqlite://{}", db_path.display()),
            );
            env.insert(
                "KORGAN__REDIS__URL".to_owned(),
                "memory://in-process".to_owned(),
            );
            BackendMode::SqliteMemory { db_path }
        }
        (Some(_), None) => {
            return Err(KorganConfigError::PartialExternalConfig(
                "DATABASE_URL is set without REDIS_URL",
            ));
        }
        (None, Some(_)) => {
            return Err(KorganConfigError::PartialExternalConfig(
                "REDIS_URL is set without DATABASE_URL",
            ));
        }
        (Some(db_url), Some(redis_url)) => {
            let is_sqlite = db_url.starts_with("sqlite://");
            let is_pg = db_url.starts_with("postgres://") || db_url.starts_with("postgresql://");
            let is_memory = redis_url.starts_with("memory://");
            let is_redis = redis_url.starts_with("redis://") || redis_url.starts_with("rediss://");

            if is_sqlite && is_memory {
                let raw_path = db_url.strip_prefix("sqlite://").unwrap_or_default().trim();
                if raw_path.is_empty() {
                    return Err(KorganConfigError::InvalidBackendPair {
                        database_url: db_url,
                        redis_url,
                    });
                }
                BackendMode::SqliteMemory {
                    db_path: PathBuf::from(raw_path),
                }
            } else if is_pg && is_redis {
                BackendMode::PostgresRedis
            } else {
                return Err(KorganConfigError::InvalidBackendPair {
                    database_url: db_url,
                    redis_url,
                });
            }
        }
    };

    if !has_any_non_empty(&env, &["KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM"]) {
        let pem = ::korgan::bootstrap::ensure_persisted_ed25519_key(&data_dir)
            .map_err(|e| KorganConfigError::KeyPersistence(e.to_string()))?;
        env.insert(
            "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
            pem.as_str().to_owned(),
        );
    }

    if !has_any_non_empty(&env, &["KORGAN__CRYPTO__AES_MASTER_KEY"]) {
        let aes = ::korgan::bootstrap::ensure_persisted_aes_key(&data_dir)
            .map_err(|e| KorganConfigError::KeyPersistence(e.to_string()))?;
        env.insert(
            "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
            aes.as_str().to_owned(),
        );
    }

    let default_base_url = "http://localhost:8168".to_owned();
    set_default_if_missing(
        &mut env,
        &["KORGAN__SERVER__PUBLIC_BASE_URL"],
        default_base_url.clone(),
    );

    let issuer_default = first_non_empty(&env, &["KORGAN__SERVER__PUBLIC_BASE_URL"])
        .unwrap_or(&default_base_url)
        .to_owned();
    set_default_if_missing(&mut env, &["KORGAN__AUTH__ISSUER"], issuer_default);

    let parsed_wadm_origins = first_non_empty(&env, &["WADM_ALLOWED_ORIGINS"]).and_then(|raw| {
        let items = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        (!items.is_empty()).then_some(items)
    });
    let default_cors = parsed_wadm_origins.unwrap_or_else(|| {
        "http://localhost:8168,http://127.0.0.1:8168,http://localhost:5173,http://127.0.0.1:5173,https://localhost:8168,https://127.0.0.1:8168".to_owned()
    });
    set_default_if_missing(
        &mut env,
        &["KORGAN__SERVER__CORS_ALLOWED_ORIGINS"],
        default_cors,
    );

    set_default_if_missing(
        &mut env,
        &["KORGAN__WEBAUTHN__RP_ID", "KORGAN__WEBAUTHN_RP_ID"],
        "localhost".to_owned(),
    );
    set_default_if_missing(
        &mut env,
        &["KORGAN__WEBAUTHN__RP_ORIGIN", "KORGAN__WEBAUTHN_RP_ORIGIN"],
        "http://localhost:8168".to_owned(),
    );
    // WebAuthn validation requires all origin hosts to match `rp_id` ("localhost"),
    // so 127.0.0.1 must NOT be included here when rp_id is "localhost".
    set_default_if_missing(
        &mut env,
        &[
            "KORGAN__WEBAUTHN__ALLOWED_ORIGINS",
            "KORGAN__WEBAUTHN_ALLOWED_ORIGINS",
        ],
        "http://localhost:8168,http://localhost:5173,https://localhost:8168".to_owned(),
    );

    let settings = ::korgan::config::Settings::load_from_env(env)?;
    Ok(KorganBootstrapConfig {
        settings: Arc::new(settings),
        backend_mode,
        data_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_env_selects_sqlite_memory_and_persists_keys() {
        let dir =
            std::env::temp_dir().join(format!("wadm_korgan_cfg_test_{}", uuid::Uuid::new_v4()));
        let cfg = load_korgan_bootstrap_config_from_env(dir.clone(), HashMap::new())
            .expect("default wadm config should validate");

        assert_eq!(
            cfg.backend_mode,
            BackendMode::SqliteMemory {
                db_path: dir.join("korgan.db")
            }
        );
        assert!(dir.join(".korgan_ed25519.pem").exists());
        assert!(dir.join(".korgan_aes_master_key").exists());
        assert_eq!(cfg.settings.server.public_base_url, "http://localhost:8168");
        assert!(cfg
            .settings
            .server
            .cors_allowed_origins
            .iter()
            .any(|o| o == "http://localhost:8168"));
        assert!(cfg
            .settings
            .server
            .cors_allowed_origins
            .iter()
            .any(|o| o == "http://localhost:5173"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_external_env_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("wadm_korgan_partial_test_{}", uuid::Uuid::new_v4()));

        let only_db = HashMap::from([(
            "DATABASE_URL".to_owned(),
            "postgres://u:p@localhost:5432/korgan".to_owned(),
        )]);
        let err1 = load_korgan_bootstrap_config_from_env(dir.clone(), only_db)
            .expect_err("DATABASE_URL without REDIS_URL must fail closed");
        assert!(matches!(err1, KorganConfigError::PartialExternalConfig(_)));

        let only_redis =
            HashMap::from([("REDIS_URL".to_owned(), "redis://localhost:6379".to_owned())]);
        let err2 = load_korgan_bootstrap_config_from_env(dir.clone(), only_redis)
            .expect_err("REDIS_URL without DATABASE_URL must fail closed");
        assert!(matches!(err2, KorganConfigError::PartialExternalConfig(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn both_postgres_and_redis_selects_postgres_redis_mode() {
        let dir =
            std::env::temp_dir().join(format!("wadm_korgan_pg_test_{}", uuid::Uuid::new_v4()));
        let env = HashMap::from([
            (
                "DATABASE_URL".to_owned(),
                "postgres://u:p@localhost:5432/korgan".to_owned(),
            ),
            ("REDIS_URL".to_owned(), "redis://localhost:6379".to_owned()),
        ]);

        let cfg = load_korgan_bootstrap_config_from_env(dir.clone(), env)
            .expect("paired PG + Redis should validate");
        assert_eq!(cfg.backend_mode, BackendMode::PostgresRedis);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn whitespace_only_wadm_allowed_origins_falls_back_to_defaults() {
        let dir =
            std::env::temp_dir().join(format!("wadm_korgan_cors_ws_test_{}", uuid::Uuid::new_v4()));
        let env = HashMap::from([("WADM_ALLOWED_ORIGINS".to_owned(), " , ".to_owned())]);

        let cfg = load_korgan_bootstrap_config_from_env(dir.clone(), env)
            .expect("whitespace-only WADM_ALLOWED_ORIGINS should fall back to defaults");
        assert!(cfg
            .settings
            .server
            .cors_allowed_origins
            .iter()
            .any(|o| o == "http://localhost:8168"));
        assert!(cfg
            .settings
            .server
            .cors_allowed_origins
            .iter()
            .any(|o| o == "http://127.0.0.1:8168"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
