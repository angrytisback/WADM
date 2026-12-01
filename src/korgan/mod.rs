//! WADM-side Korgan IAM integration runtime, configuration, and lifecycle.

pub mod admin_api;
pub mod bridge;
pub mod cli;
pub mod config;
pub mod cors;
pub mod lifecycle;

pub use bridge::KorganBridge;
pub use config::{
    korgan_db_path, load_korgan_bootstrap_config, load_korgan_bootstrap_config_from_env,
    resolve_data_dir, BackendMode, KorganBootstrapConfig, KorganConfigError,
};
pub use cors::{build_cors, build_cors_from_env};
pub use lifecycle::{KorganContext, KorganRuntime, KorganRuntimeError};
