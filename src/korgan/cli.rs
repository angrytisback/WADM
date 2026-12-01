//! WADM CLI subcommands (`wadm korgan ...`) for managing the integrated Korgan IAM engine.

use ::korgan::adapters::inbound::cli::{
    handle_audit_verify, handle_bootstrap_with_username, handle_user_unlock, AuditCommands,
    UserCommands,
};
use ::korgan::adapters::inbound::http::AppState;
use ::korgan::application::workers::EventWorker;
use ::korgan::domain::value_objects::Username;
use clap::{Parser, Subcommand};

use crate::korgan::admin_api::collect_korgan_status;
use crate::korgan::config::{
    load_korgan_bootstrap_config, resolve_data_dir, BackendMode, KorganBootstrapConfig,
};

#[derive(Debug, Parser)]
#[command(
    name = "wadm korgan",
    about = "Manage integrated Korgan IAM (status, bootstrap, audit verification, user unlock)",
    arg_required_else_help = true
)]
pub struct KorganCli {
    #[command(subcommand)]
    pub command: KorganCommand,
}

#[derive(Debug, Subcommand)]
pub enum KorganCommand {
    /// Print Korgan IAM status (backend mode, readiness, bootstrap state, JWKS summary)
    Status,
    /// Bootstrap the initial Korgan superadmin account when no admin exists
    Bootstrap {
        /// Superadmin email address
        #[arg(long)]
        email: String,
        /// Superadmin password
        #[arg(long)]
        password: String,
        /// Optional alphanumeric username
        #[arg(long)]
        username: Option<String>,
    },
    /// Audit log management commands
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },
    /// Alias for `audit verify`
    #[command(name = "verify-audit")]
    VerifyAudit,
    /// User management commands
    User {
        #[command(subcommand)]
        command: UserCommands,
    },
    /// Unlock a locked user account by email (alias for `user unlock`)
    #[command(name = "unlock-user")]
    UnlockUser {
        /// Target user email address
        #[arg(long)]
        email: String,
    },
}

async fn build_cli_state() -> Result<(KorganBootstrapConfig, AppState, EventWorker), String> {
    let data_dir = resolve_data_dir();
    let cfg = load_korgan_bootstrap_config(data_dir).map_err(|e| e.to_string())?;
    let (state, worker) = match &cfg.backend_mode {
        BackendMode::SqliteMemory { db_path } => {
            ::korgan::bootstrap::build_sqlite_state(cfg.settings.clone(), db_path)
                .await
                .map_err(|e| e.to_string())?
        }
        BackendMode::PostgresRedis => {
            let (state, worker) = ::korgan::bootstrap::build_state(cfg.settings.clone())
                .map_err(|e| e.to_string())?;
            if cfg.settings.database.run_migrations {
                if let Some(ref pg_pool) = state.pg_pool {
                    ::korgan::bootstrap::run_migrations(pg_pool)
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
            (state, worker)
        }
    };
    Ok((cfg, state, worker))
}

/// Runs the `wadm korgan` CLI subcommand from argument slice starting with `"korgan"`.
///
/// # Errors
///
/// Returns an error message when command execution fails (mapped to non-zero exit code).
pub async fn run_from_args(args: &[String]) -> Result<i32, String> {
    let cli = match KorganCli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            let code = if err.use_stderr() { 2 } else { 0 };
            let _ = err.print();
            return Ok(code);
        }
    };

    match cli.command {
        KorganCommand::Status => {
            let (cfg, state, _worker) = build_cli_state().await?;
            let status = collect_korgan_status(&state, &cfg.backend_mode).await?;
            let json = serde_json::to_string_pretty(&status)
                .map_err(|e| format!("failed to serialize status: {e}"))?;
            println!("{json}");
            Ok(0)
        }
        KorganCommand::Bootstrap {
            email,
            password,
            username,
        } => {
            if let Some(raw) = username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Username::new(raw).map_err(|e| format!("invalid username: {e}"))?;
            }

            let (_cfg, state, mut worker) = build_cli_state().await?;
            let res =
                handle_bootstrap_with_username(&state, &email, &password, username.as_deref())
                    .await;
            worker.drain().await;
            res.map_err(|e| e.to_string())?;
            Ok(0)
        }
        KorganCommand::Audit {
            command: AuditCommands::Verify,
        }
        | KorganCommand::VerifyAudit => {
            let (_cfg, state, _worker) = build_cli_state().await?;
            handle_audit_verify(&state)
                .await
                .map_err(|e| e.to_string())?;
            Ok(0)
        }
        KorganCommand::User {
            command: UserCommands::Unlock { email },
        }
        | KorganCommand::UnlockUser { email } => {
            let (_cfg, state, mut worker) = build_cli_state().await?;
            let res = handle_user_unlock(&state, &email).await;
            worker.drain().await;
            res.map_err(|e| e.to_string())?;
            Ok(0)
        }
    }
}
