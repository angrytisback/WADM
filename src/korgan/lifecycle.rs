//! Lifecycle management for the embedded Korgan IAM state and background workers
//! (`EventWorker`, `RetentionGcWorker`, and graceful shutdown coordination).

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use ::korgan::adapters::inbound::http::AppState;
use ::korgan::application::use_cases::cancellation::wait_for_shielded_tasks;
use ::korgan::application::workers::RetentionGcWorker;

use crate::korgan::config::{
    load_korgan_bootstrap_config, resolve_data_dir, BackendMode, KorganConfigError,
};

/// Errors raised while starting the Korgan runtime inside WADM.
#[derive(Debug)]
pub enum KorganRuntimeError {
    /// Configuration or key bootstrap error.
    Config(KorganConfigError),

    /// Prometheus metrics installation error.
    Telemetry(::korgan::telemetry::TelemetryError),

    /// State / adapter initialization error.
    Bootstrap(String),

    /// Database migration error.
    Migration(String),
}

impl fmt::Display for KorganRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => write!(f, "korgan configuration error: {err}"),
            Self::Telemetry(err) => write!(f, "korgan telemetry error: {err}"),
            Self::Bootstrap(msg) => write!(f, "korgan state bootstrap error: {msg}"),
            Self::Migration(msg) => write!(f, "korgan database migration error: {msg}"),
        }
    }
}

impl std::error::Error for KorganRuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(err) => Some(err),
            Self::Telemetry(err) => Some(err),
            Self::Bootstrap(_) | Self::Migration(_) => None,
        }
    }
}

impl From<KorganConfigError> for KorganRuntimeError {
    fn from(err: KorganConfigError) -> Self {
        Self::Config(err)
    }
}

impl From<::korgan::telemetry::TelemetryError> for KorganRuntimeError {
    fn from(err: ::korgan::telemetry::TelemetryError) -> Self {
        Self::Telemetry(err)
    }
}

/// Lightweight cloneable context injected into Actix-Web `web::Data` for M3 route handlers.
#[derive(Clone, Debug)]
pub struct KorganContext {
    /// Shared Korgan application state.
    pub state: AppState,
    /// Active storage backend mode (`SqliteMemory` or `PostgresRedis`).
    pub backend_mode: BackendMode,
    /// Resolved WADM data directory path.
    pub data_dir: PathBuf,
}

/// Owns the Korgan [`AppState`] and background Tokio workers (`EventWorker` and
/// `RetentionGcWorker`), coordinating ordered graceful shutdown.
pub struct KorganRuntime {
    state: AppState,
    backend_mode: BackendMode,
    data_dir: PathBuf,
    shutdown_token: CancellationToken,
    worker_stop_tx: watch::Sender<bool>,
    gc_stop_tx: watch::Sender<bool>,
    event_worker_handle: Option<JoinHandle<()>>,
    gc_worker_handle: Option<JoinHandle<()>>,
    gauge_sync_handle: Option<JoinHandle<()>>,
    bridge_task_handle: Option<JoinHandle<()>>,
    metrics_server_handle: Option<JoinHandle<()>>,
    shutdown_drain_timeout: Duration,
    metrics_grace_timeout: Duration,
}

impl std::fmt::Debug for KorganRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KorganRuntime")
            .field("backend_mode", &self.backend_mode)
            .field("data_dir", &self.data_dir)
            .field("shutdown_drain_timeout", &self.shutdown_drain_timeout)
            .finish_non_exhaustive()
    }
}

impl KorganRuntime {
    /// Starts Korgan using the default WADM data directory (`$WADM_DATA_DIR` -> `/var/lib/wadm` -> `./data`).
    ///
    /// # Errors
    ///
    /// Returns [`KorganRuntimeError`] if configuration, key persistence, DB migrations,
    /// or worker initialization fails.
    pub async fn start() -> Result<Self, KorganRuntimeError> {
        Self::start_with_data_dir(resolve_data_dir()).await
    }

    /// Starts Korgan using an explicit `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`KorganRuntimeError`] if configuration, key persistence, DB migrations,
    /// or worker initialization fails.
    pub async fn start_with_data_dir(data_dir: PathBuf) -> Result<Self, KorganRuntimeError> {
        let _prom = ::korgan::telemetry::init_prometheus()?;
        let cfg = load_korgan_bootstrap_config(data_dir)?;
        let settings = cfg.settings;
        let backend_mode = cfg.backend_mode;
        let resolved_data_dir = cfg.data_dir;

        let (state, worker) = match &backend_mode {
            BackendMode::SqliteMemory { db_path } => {
                ::korgan::bootstrap::build_sqlite_state(settings.clone(), db_path)
                    .await
                    .map_err(|e| KorganRuntimeError::Bootstrap(e.to_string()))?
            }
            BackendMode::PostgresRedis => {
                let (state, worker) = ::korgan::bootstrap::build_state(settings.clone())
                    .map_err(|e| KorganRuntimeError::Bootstrap(e.to_string()))?;
                if settings.database.run_migrations {
                    if let Some(ref pg_pool) = state.pg_pool {
                        ::korgan::bootstrap::run_migrations(pg_pool)
                            .await
                            .map_err(|e| KorganRuntimeError::Migration(e.to_string()))?;
                    }
                }
                (state, worker)
            }
        };

        let shutdown_token = CancellationToken::new();

        let metrics_grace_timeout = settings.server.shutdown_grace();
        let metrics_server_handle = if let Some(metrics_addr) = settings.metrics_socket_addr() {
            let metrics_listener =
                tokio::net::TcpListener::bind(metrics_addr)
                    .await
                    .map_err(|e| {
                        KorganRuntimeError::Bootstrap(format!(
                            "failed to bind Korgan metrics listener on {metrics_addr}: {e}"
                        ))
                    })?;
            let metrics_shutdown = shutdown_token.clone();
            let metrics_grace = metrics_grace_timeout;
            Some(tokio::spawn(async move {
                if let Err(e) = ::korgan::serve(
                    metrics_listener,
                    ::korgan::build_metrics_router(),
                    async move { metrics_shutdown.cancelled().await },
                    metrics_grace,
                )
                .await
                {
                    log::error!("Korgan metrics server terminated with error: {e}");
                }
            }))
        } else {
            None
        };

        let (worker_stop_tx, worker_stop_rx) = watch::channel(false);
        let (gc_stop_tx, gc_stop_rx) = watch::channel(false);

        let event_worker_handle = Some(tokio::spawn(worker.run(worker_stop_rx)));

        let gc_worker = RetentionGcWorker::new(
            state.session_repo.clone(),
            state.user_repo.clone(),
            settings.workers.gc_interval(),
            settings.workers.gc_batch_size,
            settings.workers.unverified_retention(),
        )
        .with_token_store(state.token_store.clone());
        let gc_worker_handle = Some(tokio::spawn(gc_worker.run(gc_stop_rx)));

        let gauge_state = state.clone();
        let gauge_sync_handle = Some(tokio::spawn(async move {
            gauge_state.sync_telemetry_gauges().await;
        }));

        let token_clone = shutdown_token.clone();
        let w_tx = worker_stop_tx.clone();
        let g_tx = gc_stop_tx.clone();
        let bridge_task_handle = Some(tokio::spawn(async move {
            token_clone.cancelled().await;
            let _ = w_tx.send(true);
            let _ = g_tx.send(true);
        }));

        log::info!(
            "Korgan IAM runtime started (backend={:?}, data_dir={})",
            backend_mode,
            resolved_data_dir.display()
        );

        Ok(Self {
            state,
            backend_mode,
            data_dir: resolved_data_dir,
            shutdown_token,
            worker_stop_tx,
            gc_stop_tx,
            event_worker_handle,
            gc_worker_handle,
            gauge_sync_handle,
            bridge_task_handle,
            metrics_server_handle,
            shutdown_drain_timeout: settings.workers.shutdown_drain(),
            metrics_grace_timeout,
        })
    }

    /// Returns a cloned handle to Korgan's [`AppState`].
    #[must_use]
    pub fn state(&self) -> AppState {
        self.state.clone()
    }

    /// Returns a lightweight cloneable [`KorganContext`] for Actix-Web `web::Data`.
    #[must_use]
    pub fn context(&self) -> KorganContext {
        KorganContext {
            state: self.state.clone(),
            backend_mode: self.backend_mode.clone(),
            data_dir: self.data_dir.clone(),
        }
    }

    /// Returns the active [`BackendMode`].
    #[must_use]
    pub const fn backend_mode(&self) -> &BackendMode {
        &self.backend_mode
    }

    /// Returns the resolved WADM data directory path.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns a clone of the runtime's [`CancellationToken`].
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown_token.clone()
    }

    /// Drains in-flight shielded tasks, signals Korgan background workers, and awaits clean exit
    /// within the configured `shutdown_drain_secs` timeout.
    pub async fn shutdown(mut self) {
        let drain_timeout = self.shutdown_drain_timeout;
        log::info!(
            "Draining Korgan shielded tasks (timeout={}s)...",
            drain_timeout.as_secs()
        );

        // Phase 1: Drain shielded tasks FIRST so in-flight audit outbox / blacklist writes finish.
        if !wait_for_shielded_tasks(drain_timeout).await {
            log::warn!(
                "Korgan shielded task draining timed out after {}s",
                drain_timeout.as_secs()
            );
        }

        // Phase 2: Signal EventWorker and RetentionGcWorker to drain and stop.
        self.shutdown_token.cancel();
        let _ = self.worker_stop_tx.send(true);
        let _ = self.gc_stop_tx.send(true);

        if let Some(mut handle) = self.metrics_server_handle.take() {
            let metrics_timeout = self
                .metrics_grace_timeout
                .saturating_add(Duration::from_secs(2));
            match tokio::time::timeout(metrics_timeout, &mut handle).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => log::error!("Korgan metrics server terminated abnormally: {e}"),
                Err(_) => {
                    log::error!(
                        "Korgan metrics server did not exit within {}s; aborting",
                        metrics_timeout.as_secs()
                    );
                    handle.abort();
                    let _ = handle.await;
                }
            }
        }

        if let Some(mut handle) = self.event_worker_handle.take() {
            match tokio::time::timeout(drain_timeout, &mut handle).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => log::error!("Korgan event-worker terminated abnormally: {e}"),
                Err(_) => {
                    log::error!(
                        "Korgan event-worker did not exit within {}s; aborting",
                        drain_timeout.as_secs()
                    );
                    handle.abort();
                    let _ = handle.await;
                }
            }
        }

        if let Some(mut handle) = self.gc_worker_handle.take() {
            match tokio::time::timeout(drain_timeout, &mut handle).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => log::error!("Korgan retention-gc worker terminated abnormally: {e}"),
                Err(_) => {
                    log::error!(
                        "Korgan retention-gc worker did not exit within {}s; aborting",
                        drain_timeout.as_secs()
                    );
                    handle.abort();
                    let _ = handle.await;
                }
            }
        }

        if let Some(handle) = self.gauge_sync_handle.take() {
            handle.abort();
        }
        if let Some(handle) = self.bridge_task_handle.take() {
            let _ = handle.await;
        }

        log::info!("Korgan IAM runtime stopped");
    }
}

impl Drop for KorganRuntime {
    fn drop(&mut self) {
        self.shutdown_token.cancel();
        let _ = self.worker_stop_tx.send(true);
        let _ = self.gc_stop_tx.send(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn korgan_runtime_starts_checks_readiness_and_shuts_down_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "wadm_korgan_lifecycle_test_{}",
            uuid::Uuid::new_v4()
        ));

        let runtime = KorganRuntime::start_with_data_dir(dir.clone())
            .await
            .expect("KorganRuntime should start in SQLite+Memory mode");

        assert!(matches!(
            runtime.backend_mode(),
            BackendMode::SqliteMemory { .. }
        ));
        assert!(runtime.state().is_sqlite_backend());
        assert_eq!(runtime.data_dir(), dir.as_path());

        runtime
            .state()
            .check_readiness()
            .await
            .expect("SQLite+Memory readiness probe must succeed");

        let ctx = runtime.context();
        assert!(ctx.state.is_sqlite_backend());

        runtime.shutdown().await;

        let _ = std::fs::remove_dir_all(&dir);
    }
}
