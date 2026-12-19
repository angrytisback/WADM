//! Container backend: one isolated `nginx:<ver>-alpine` (+ `php:<ver>-fpm-alpine`) compose stack
//! per site under `<data dir>/sites/<id>/`, fronted by the panel's reverse proxy.

use super::config::{self, LogKind, SiteConfig};
use super::registry::site_route_app_id;
use super::templates::{self, PhpSettings};
use super::{LogFn, RuntimeKind, Site, SiteError, SiteRuntimeDriver, SiteStatus, SitesDatabase};
use crate::proxy::{ProxyDatabase, ProxyRoute};
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, BufReader};

const COMPOSE_FILE: &str = "docker-compose.yml";
const NGINX_CONF: &str = "conf/nginx.conf";
const PHP_INI: &str = "conf/php.ini";
const FPM_POOL: &str = "conf/fpm-pool.conf";
/// Operator-edited state that must survive regenerating the managed files.
const PHP_SETTINGS_FILE: &str = "conf/wadm-php-settings.json";
const CUSTOM_NGINX_FILE: &str = "conf/wadm-custom-nginx.conf";
/// Everything a failed update must be able to put back, operator edits included.
const MANAGED_FILES: [&str; 6] = [
    COMPOSE_FILE,
    NGINX_CONF,
    PHP_INI,
    FPM_POOL,
    PHP_SETTINGS_FILE,
    CUSTOM_NGINX_FILE,
];
/// Largest tail of a log file that is read into memory.
const MAX_LOG_READ_BYTES: u64 = 512 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Executes `docker ...` commands; abstracted so the driver can be tested without Docker.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Runs `docker <args>` in `cwd`, forwarding every output line to `log`.
    async fn docker(
        &self,
        args: &[String],
        cwd: Option<&Path>,
        log: LogFn<'_>,
    ) -> Result<(), String>;
    /// Whether something accepts TCP connections on `127.0.0.1:<port>`.
    async fn port_open(&self, port: u16) -> bool;
}

pub struct DockerRunner;

#[async_trait]
impl CommandRunner for DockerRunner {
    async fn docker(
        &self,
        args: &[String],
        cwd: Option<&Path>,
        log: LogFn<'_>,
    ) -> Result<(), String> {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut cmd = tokio::process::Command::from(crate::api::docker::docker_command(&arg_refs));
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to start docker: {e}"))?;
        let stdout = child.stdout.take().ok_or("docker stdout unavailable")?;
        let stderr = child.stderr.take().ok_or("docker stderr unavailable")?;

        let run = async {
            let mut out = BufReader::new(stdout).lines();
            let mut err = BufReader::new(stderr).lines();
            let mut last = String::new();
            let (mut out_open, mut err_open) = (true, true);
            while out_open || err_open {
                tokio::select! {
                    line = out.next_line(), if out_open => match line {
                        Ok(Some(l)) => log(&l),
                        _ => out_open = false,
                    },
                    line = err.next_line(), if err_open => match line {
                        Ok(Some(l)) => {
                            log(&l);
                            last = l;
                        }
                        _ => err_open = false,
                    },
                }
            }
            let status = child.wait().await.map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else if last.is_empty() {
                Err(format!("docker exited with {status}"))
            } else {
                Err(last)
            }
        };
        tokio::time::timeout(COMMAND_TIMEOUT, run)
            .await
            .map_err(|_| "docker command timed out".to_string())?
    }

    async fn port_open(&self, port: u16) -> bool {
        matches!(
            tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::TcpStream::connect(("127.0.0.1", port))
            )
            .await,
            Ok(Ok(_))
        )
    }
}

pub struct ContainerSiteDriver {
    root: PathBuf,
    db: Arc<SitesDatabase>,
    proxy: Arc<ProxyDatabase>,
    runner: Arc<dyn CommandRunner>,
    health_attempts: u32,
    health_interval: Duration,
}

/// Contents of the managed files before a rewrite, so a failed update can be undone exactly.
struct Snapshot(Vec<(&'static str, Option<Vec<u8>>)>);

fn driver_err(e: impl std::fmt::Display) -> SiteError {
    SiteError::Driver(e.to_string())
}

impl ContainerSiteDriver {
    pub fn new(root: PathBuf, db: Arc<SitesDatabase>, proxy: Arc<ProxyDatabase>) -> Self {
        Self::with_runner(root, db, proxy, Arc::new(DockerRunner))
    }

    pub fn with_runner(
        root: PathBuf,
        db: Arc<SitesDatabase>,
        proxy: Arc<ProxyDatabase>,
        runner: Arc<dyn CommandRunner>,
    ) -> Self {
        Self {
            root,
            db,
            proxy,
            runner,
            health_attempts: 30,
            health_interval: Duration::from_secs(1),
        }
    }

    #[cfg(test)]
    fn with_fast_health(mut self) -> Self {
        self.health_attempts = 2;
        self.health_interval = Duration::from_millis(1);
        self
    }

    /// `<root>/<id>`; the id is validated so it can never escape `root`.
    pub fn site_dir(&self, site_id: &str) -> Result<PathBuf, SiteError> {
        if !super::is_valid_site_id(site_id) {
            return Err(SiteError::Driver("invalid site id".into()));
        }
        Ok(self.root.join(site_id))
    }

    async fn compose(&self, site: &Site, extra: &[&str], log: LogFn<'_>) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        let project = templates::compose_project_name(&site.id);
        let mut args: Vec<String> = ["compose", "-p", project.as_str(), "-f", COMPOSE_FILE]
            .iter()
            .map(|s| s.to_string())
            .collect();
        args.extend(extra.iter().map(|s| s.to_string()));
        self.runner
            .docker(&args, Some(&dir), log)
            .await
            .map_err(SiteError::Driver)
    }

    async fn read_opt(path: &Path) -> Option<Vec<u8>> {
        tokio::fs::read(path).await.ok()
    }

    /// Operator-edited PHP settings and custom Nginx rules, if any were saved.
    async fn load_custom(&self, dir: &Path) -> (PhpSettings, Option<String>) {
        let settings = Self::read_opt(&dir.join(PHP_SETTINGS_FILE))
            .await
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let custom = Self::read_opt(&dir.join(CUSTOM_NGINX_FILE))
            .await
            .and_then(|b| String::from_utf8(b).ok());
        (settings, custom)
    }

    async fn write_file(path: &Path, content: &str) -> Result<(), SiteError> {
        tokio::fs::write(path, content)
            .await
            .map_err(|e| driver_err(format!("write {}: {e}", path.display())))
    }

    /// Creates the directory layout and (re)writes every managed file for `site`.
    async fn write_layout(&self, site: &Site) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        for sub in ["public", "conf", "logs"] {
            tokio::fs::create_dir_all(dir.join(sub))
                .await
                .map_err(|e| driver_err(format!("create {sub}: {e}")))?;
        }
        let (php_settings, custom) = self.load_custom(&dir).await;
        Self::write_file(&dir.join(COMPOSE_FILE), &templates::docker_compose(site)).await?;
        Self::write_file(
            &dir.join(NGINX_CONF),
            &templates::nginx_conf(site, custom.as_deref()),
        )
        .await?;
        if site.runtime_kind == RuntimeKind::PhpNginx {
            Self::write_file(&dir.join(PHP_INI), &templates::php_ini(&php_settings)).await?;
            Self::write_file(&dir.join(FPM_POOL), &templates::fpm_pool_conf(site)).await?;
        }
        Ok(())
    }

    async fn write_placeholder(&self, site: &Site) -> Result<(), SiteError> {
        let public = self.site_dir(&site.id)?.join("public");
        let mut entries = tokio::fs::read_dir(&public).await.map_err(driver_err)?;
        if entries.next_entry().await.map_err(driver_err)?.is_none() {
            let (name, body) = templates::placeholder_page(site);
            Self::write_file(&public.join(name), &body).await?;
        }
        Ok(())
    }

    async fn snapshot(&self, site: &Site) -> Result<Snapshot, SiteError> {
        let dir = self.site_dir(&site.id)?;
        let mut files = Vec::new();
        for rel in MANAGED_FILES {
            files.push((rel, Self::read_opt(&dir.join(rel)).await));
        }
        Ok(Snapshot(files))
    }

    async fn restore(&self, site: &Site, snapshot: &Snapshot) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        for (rel, content) in &snapshot.0 {
            let path = dir.join(rel);
            match content {
                Some(bytes) => tokio::fs::write(&path, bytes).await.map_err(driver_err)?,
                None => {
                    let _ = tokio::fs::remove_file(&path).await;
                }
            }
        }
        Ok(())
    }

    /// `nginx -t` (and `php-fpm -t`) inside throw-away containers built from the site's files.
    async fn validate_config(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        log("Validating Nginx configuration (nginx -t)");
        self.compose(
            site,
            &[
                "run",
                "--rm",
                "--no-deps",
                "-T",
                "--entrypoint",
                "nginx",
                "nginx",
                "-t",
            ],
            log,
        )
        .await
        .map_err(|e| SiteError::Driver(format!("nginx configuration test failed: {e}")))?;
        if site.runtime_kind == RuntimeKind::PhpNginx {
            log("Validating PHP-FPM configuration (php-fpm -t)");
            self.compose(
                site,
                &[
                    "run",
                    "--rm",
                    "--no-deps",
                    "-T",
                    "--entrypoint",
                    "php-fpm",
                    "php",
                    "-t",
                ],
                log,
            )
            .await
            .map_err(|e| SiteError::Driver(format!("php-fpm configuration test failed: {e}")))?;
        }
        Ok(())
    }

    /// Writes the operator settings, regenerates the managed files and tests the result.
    async fn write_and_test_config(
        &self,
        site: &Site,
        config: &SiteConfig,
        log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        tokio::fs::create_dir_all(dir.join("conf"))
            .await
            .map_err(driver_err)?;
        let settings = serde_json::to_string_pretty(&config.php).map_err(driver_err)?;
        Self::write_file(&dir.join(PHP_SETTINGS_FILE), &settings).await?;
        if config.custom_nginx.trim().is_empty() {
            let _ = tokio::fs::remove_file(dir.join(CUSTOM_NGINX_FILE)).await;
        } else {
            Self::write_file(&dir.join(CUSTOM_NGINX_FILE), &config.custom_nginx).await?;
        }
        self.write_layout(site).await?;

        let output = Mutex::new(Vec::<String>::new());
        let collect = |line: &str| {
            if let Ok(mut out) = output.lock() {
                out.push(line.to_string());
            }
            log(line);
        };
        match self.validate_config(site, &collect).await {
            Ok(()) => Ok(()),
            Err(SiteError::Driver(msg)) => {
                let lines = output.into_inner().unwrap_or_default();
                let start = templates::nginx_conf(site, None).lines().count() + 2;
                let detail = lines
                    .iter()
                    .find(|l| l.contains("[emerg]") || l.contains("ERROR:"))
                    .cloned()
                    .unwrap_or(msg);
                Err(SiteError::InvalidConfig {
                    message: detail,
                    line: config::custom_error_line(&lines, start),
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Makes a running site pick up new files: Nginx reloads, PHP-FPM restarts.
    async fn reload_running(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        self.compose(site, &["exec", "-T", "nginx", "nginx", "-s", "reload"], log)
            .await?;
        if site.runtime_kind == RuntimeKind::PhpNginx {
            self.compose(site, &["restart", "php"], log).await?;
        }
        Ok(())
    }

    async fn wait_healthy(&self, port: u16, log: LogFn<'_>) -> bool {
        for attempt in 1..=self.health_attempts {
            if self.runner.port_open(port).await {
                log(&format!("Site answers on 127.0.0.1:{port}"));
                return true;
            }
            if attempt < self.health_attempts {
                tokio::time::sleep(self.health_interval).await;
            }
        }
        false
    }

    fn cleanup_site_routes(&self, site_id: &str) -> Result<(), SiteError> {
        let base = site_route_app_id(site_id);
        let alias_prefix = format!("{base}-alias-");
        let routes = self
            .proxy
            .list_routes()
            .map_err(|e| SiteError::Storage(e.to_string()))?;
        for r in routes {
            if r.app_id == base || r.app_id.starts_with(&alias_prefix) {
                self.proxy
                    .delete_route_by_app_id(&r.app_id)
                    .map_err(|e| SiteError::Storage(e.to_string()))?;
            }
        }
        Ok(())
    }

    fn register_route(&self, site: &Site) -> Result<(), SiteError> {
        self.cleanup_site_routes(&site.id)?;
        let base_app_id = site_route_app_id(&site.id);
        let target_url = format!("http://127.0.0.1:{}", site.local_port);
        let now = chrono::Utc::now().to_rfc3339();
        let primary = ProxyRoute {
            id: uuid::Uuid::new_v4().to_string(),
            app_id: base_app_id.clone(),
            domain: Some(site.domain.clone()),
            path_prefix: None,
            target_url: target_url.clone(),
            websocket_support: true,
            created_at: now.clone(),
        };
        self.proxy
            .create_or_update_route(&primary)
            .map_err(|e| SiteError::Storage(e.to_string()))?;
        for (i, alias) in site.aliases.iter().enumerate() {
            let route = ProxyRoute {
                id: uuid::Uuid::new_v4().to_string(),
                app_id: format!("{base_app_id}-alias-{i}"),
                domain: Some(alias.clone()),
                path_prefix: None,
                target_url: target_url.clone(),
                websocket_support: true,
                created_at: now.clone(),
            };
            self.proxy
                .create_or_update_route(&route)
                .map_err(|e| SiteError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    fn remove_route(&self, site_id: &str) {
        if let Err(e) = self.cleanup_site_routes(site_id) {
            log::warn!("failed to remove proxy route of site {site_id}: {e}");
        }
    }

    fn fail(&self, site_id: &str, err: &SiteError) {
        if let Err(e) = self
            .db
            .set_status(site_id, SiteStatus::Error, Some(&err.to_string()))
        {
            log::error!("failed to record error state for site {site_id}: {e}");
        }
    }

    async fn bring_up(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        self.compose(site, &["up", "-d", "--remove-orphans"], log)
            .await?;
        if !self.wait_healthy(site.local_port, log).await {
            return Err(SiteError::Driver(format!(
                "site did not answer on 127.0.0.1:{}",
                site.local_port
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl SiteRuntimeDriver for ContainerSiteDriver {
    async fn available(&self) -> bool {
        let noop = |_: &str| {};
        self.runner
            .docker(
                &[
                    "version".into(),
                    "--format".into(),
                    "{{.Server.Version}}".into(),
                ],
                None,
                &noop,
            )
            .await
            .is_ok()
    }

    async fn create_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        let result: Result<(), SiteError> = async {
            log(&format!("Creating site {} ({})", site.domain, site.id));
            self.write_layout(site).await?;
            self.write_placeholder(site).await?;
            log("Pulling runtime images");
            self.compose(site, &["pull"], log).await?;
            self.validate_config(site, log).await?;
            log("Starting containers");
            self.bring_up(site, log).await?;
            self.register_route(site)
        }
        .await;

        match result {
            Ok(()) => {
                self.db.set_status(&site.id, SiteStatus::Running, None)?;
                log("Site is running and routed by the panel proxy");
                Ok(())
            }
            Err(e) => {
                log(&format!("Creation failed: {e}"));
                let _ = self.compose(site, &["down", "--remove-orphans"], log).await;
                self.remove_route(&site.id);
                self.fail(&site.id, &e);
                Err(e)
            }
        }
    }

    async fn start_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        match self
            .bring_up(site, log)
            .await
            .and_then(|()| self.register_route(site))
        {
            Ok(()) => Ok(self.db.set_status(&site.id, SiteStatus::Running, None)?),
            Err(e) => {
                self.fail(&site.id, &e);
                Err(e)
            }
        }
    }

    async fn stop_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        match self.compose(site, &["stop"], log).await {
            Ok(()) => Ok(self.db.set_status(&site.id, SiteStatus::Stopped, None)?),
            Err(e) => {
                self.fail(&site.id, &e);
                Err(e)
            }
        }
    }

    async fn restart_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        let result = async {
            self.compose(site, &["restart"], log).await?;
            if self.wait_healthy(site.local_port, log).await {
                Ok(())
            } else {
                Err(SiteError::Driver(format!(
                    "site did not answer on 127.0.0.1:{}",
                    site.local_port
                )))
            }
        }
        .await;
        match result {
            Ok(()) => Ok(self.db.set_status(&site.id, SiteStatus::Running, None)?),
            Err(e) => {
                self.fail(&site.id, &e);
                Err(e)
            }
        }
    }

    async fn switch_runtime(
        &self,
        current: &Site,
        target: &Site,
        log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        if current.id != target.id {
            return Err(SiteError::Driver(
                "runtime switch must keep the same site".into(),
            ));
        }
        self.db
            .set_status(&current.id, SiteStatus::Updating, None)?;
        let snapshot = self.snapshot(current).await?;

        // Phase 1: prepare and validate while the old stack keeps serving traffic.
        let prepared: Result<(), SiteError> = async {
            log("Writing new runtime configuration");
            self.write_layout(target).await?;
            log("Pre-pulling target images");
            self.compose(target, &["pull"], log).await?;
            self.validate_config(target, log).await
        }
        .await;
        if let Err(e) = prepared {
            log(&format!(
                "Validation failed, keeping the current runtime: {e}"
            ));
            self.restore(current, &snapshot).await?;
            self.db.set_status(
                &current.id,
                current.status,
                Some(&format!("runtime update rejected: {e}")),
            )?;
            return Err(e);
        }

        // Phase 2: swap containers and verify; undo everything if the site does not come back.
        log("Swapping containers");
        match self.bring_up(target, log).await {
            Ok(()) => {
                self.register_route(target)?;
                self.db.update_runtime(target)?;
                self.db.set_status(&target.id, SiteStatus::Running, None)?;
                log("Runtime switched");
                Ok(())
            }
            Err(e) => {
                log(&format!("Health check failed ({e}); rolling back"));
                self.restore(current, &snapshot).await?;
                match self.bring_up(current, log).await {
                    Ok(()) => {
                        self.db.set_status(
                            &current.id,
                            SiteStatus::Running,
                            Some(&format!("runtime update rolled back: {e}")),
                        )?;
                        Err(SiteError::Driver(format!(
                            "update failed and was rolled back: {e}"
                        )))
                    }
                    Err(rollback_err) => {
                        let both = SiteError::Driver(format!(
                            "update failed ({e}) and rollback failed ({rollback_err})"
                        ));
                        self.fail(&current.id, &both);
                        Err(both)
                    }
                }
            }
        }
    }

    async fn read_config(&self, site: &Site) -> Result<SiteConfig, SiteError> {
        let dir = self.site_dir(&site.id)?;
        let (php, custom) = self.load_custom(&dir).await;
        Ok(SiteConfig {
            php,
            custom_nginx: custom.unwrap_or_default(),
        })
    }

    async fn apply_config(
        &self,
        site: &Site,
        config: &SiteConfig,
        log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        let config = config.clone().normalized();
        config.validate()?;
        let snapshot = self.snapshot(site).await?;
        let running = site.status == SiteStatus::Running;

        let mut result = self.write_and_test_config(site, &config, log).await;
        if result.is_ok() && running {
            log("Reloading the running site");
            result = self.reload_running(site, log).await;
            if result.is_err() {
                // Files were valid but the live reload failed: put the old ones back and make
                // the running containers agree with them again.
                if self.restore(site, &snapshot).await.is_ok() {
                    let _ = self.reload_running(site, log).await;
                }
                return result;
            }
        }
        if result.is_err() {
            log("Configuration rejected - restoring the previous files");
            if let Err(e) = self.restore(site, &snapshot).await {
                log::error!("failed to restore config of site {}: {e}", site.id);
                self.fail(&site.id, &e);
            }
        }
        result
    }

    async fn read_logs(
        &self,
        site: &Site,
        kind: LogKind,
        max_lines: usize,
    ) -> Result<String, SiteError> {
        let path = self.site_dir(&site.id)?.join("logs").join(kind.file_name());
        // A site's own code must not be able to point a log at some other file on the host.
        match tokio::fs::symlink_metadata(&path).await {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(SiteError::Driver("log file is not a regular file".into()))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(driver_err(e)),
        }
        let mut file = tokio::fs::File::open(&path).await.map_err(driver_err)?;
        let len = file.metadata().await.map_err(driver_err)?.len();
        let start = len.saturating_sub(MAX_LOG_READ_BYTES);
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(driver_err)?;
        let mut buf = Vec::new();
        file.take(MAX_LOG_READ_BYTES)
            .read_to_end(&mut buf)
            .await
            .map_err(driver_err)?;
        Ok(config::tail_lines(
            &buf,
            max_lines.clamp(1, config::MAX_LOG_LINES),
            start > 0,
        ))
    }

    async fn delete_site(
        &self,
        site: &Site,
        purge_files: bool,
        log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        if tokio::fs::try_exists(dir.join(COMPOSE_FILE))
            .await
            .unwrap_or(false)
        {
            log("Removing containers");
            if let Err(e) = self
                .compose(site, &["down", "-v", "--remove-orphans"], log)
                .await
            {
                self.fail(&site.id, &e);
                return Err(e);
            }
        }
        self.remove_route(&site.id);
        if purge_files {
            log("Deleting site files");
            match tokio::fs::remove_dir_all(&dir).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(driver_err(format!("remove {}: {e}", dir.display()))),
            }
        } else {
            log("Keeping the document root; removing generated configuration");
            for sub in ["conf", "logs"] {
                let _ = tokio::fs::remove_dir_all(dir.join(sub)).await;
            }
            let _ = tokio::fs::remove_file(dir.join(COMPOSE_FILE)).await;
        }
        self.db.delete(&site.id)?;
        log("Site deleted");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sites::registry::register_site;
    use crate::sites::{SiteCreateRequest, SiteRuntimeUpdate};
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use tempfile::TempDir;

    #[derive(Default)]
    struct MockRunner {
        calls: Mutex<Vec<String>>,
        fail_on: Mutex<Vec<String>>,
        /// Lines the failing command prints before it exits non-zero.
        fail_output: Mutex<Vec<String>>,
        ports: Mutex<VecDeque<bool>>,
    }

    impl MockRunner {
        fn fail_when(&self, needle: &str) {
            self.fail_on.lock().unwrap().push(needle.to_string());
        }
        fn fail_with_output(&self, needle: &str, lines: &[&str]) {
            self.fail_when(needle);
            *self.fail_output.lock().unwrap() = lines.iter().map(|l| l.to_string()).collect();
        }
        fn script_ports(&self, results: &[bool]) {
            *self.ports.lock().unwrap() = results.iter().copied().collect();
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn count(&self, needle: &str) -> usize {
            self.calls().iter().filter(|c| c.contains(needle)).count()
        }
    }

    #[async_trait]
    impl CommandRunner for MockRunner {
        async fn docker(
            &self,
            args: &[String],
            _cwd: Option<&Path>,
            log: LogFn<'_>,
        ) -> Result<(), String> {
            let line = args.join(" ");
            log(&format!("$ docker {line}"));
            self.calls.lock().unwrap().push(line.clone());
            if self
                .fail_on
                .lock()
                .unwrap()
                .iter()
                .any(|n| line.contains(n.as_str()))
            {
                for out in self.fail_output.lock().unwrap().iter() {
                    log(out);
                }
                return Err(format!("mock failure for: {line}"));
            }
            Ok(())
        }
        async fn port_open(&self, _port: u16) -> bool {
            self.ports.lock().unwrap().pop_front().unwrap_or(true)
        }
    }

    struct Fixture {
        _dir: TempDir,
        root: PathBuf,
        db: Arc<SitesDatabase>,
        proxy: Arc<ProxyDatabase>,
        runner: Arc<MockRunner>,
        driver: ContainerSiteDriver,
    }

    fn fixture() -> Fixture {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("sites");
        let db = Arc::new(SitesDatabase::new_in_memory().unwrap());
        let proxy = Arc::new(ProxyDatabase::new_in_memory().unwrap());
        let runner = Arc::new(MockRunner::default());
        let driver = ContainerSiteDriver::with_runner(
            root.clone(),
            db.clone(),
            proxy.clone(),
            runner.clone(),
        )
        .with_fast_health();
        Fixture {
            _dir: dir,
            root,
            db,
            proxy,
            runner,
            driver,
        }
    }

    fn new_site(f: &Fixture, kind: RuntimeKind) -> Site {
        let req = SiteCreateRequest {
            domain: "shop.example.com".into(),
            aliases: Vec::new(),
            runtime_kind: kind,
            nginx_version: Some("1.26".into()),
            php_version: (kind == RuntimeKind::PhpNginx).then(|| "8.3".to_string()),
            memory_limit_mb: None,
            cpus: None,
        };
        register_site(&f.db, &f.proxy, &req.validate().unwrap()).unwrap()
    }

    fn noop(_: &str) {}

    fn read(f: &Fixture, site: &Site, rel: &str) -> String {
        std::fs::read_to_string(f.root.join(&site.id).join(rel)).unwrap()
    }

    #[tokio::test]
    async fn create_site_lays_out_files_starts_stack_and_routes_the_domain() {
        let f = fixture();
        let site = new_site(&f, RuntimeKind::PhpNginx);
        f.driver.create_site(&site, &noop).await.unwrap();

        let compose = read(&f, &site, "docker-compose.yml");
        assert!(compose.contains("nginx:1.26-alpine") && compose.contains("php:8.3-fpm-alpine"));
        assert!(read(&f, &site, "conf/nginx.conf").contains("server_name shop.example.com;"));
        assert!(read(&f, &site, "conf/fpm-pool.conf").contains("pm = ondemand"));
        assert!(read(&f, &site, "public/index.php").contains("shop.example.com"));

        let calls = f.runner.calls();
        let pos = |needle: &str| {
            calls
                .iter()
                .position(|c| c.contains(needle))
                .unwrap_or_else(|| panic!("{needle} not run: {calls:?}"))
        };
        assert!(
            pos(" pull") < pos("nginx -t")
                && pos("nginx -t") < pos("php-fpm")
                && pos("php-fpm") < pos(" up -d")
        );

        let route = f
            .proxy
            .get_route_by_domain("shop.example.com")
            .unwrap()
            .unwrap();
        assert_eq!(
            route.target_url,
            format!("http://127.0.0.1:{}", site.local_port)
        );
        let stored = f.db.get(&site.id).unwrap().unwrap();
        assert_eq!(
            (stored.status, stored.last_error),
            (SiteStatus::Running, None)
        );
    }

    #[tokio::test]
    async fn create_site_keeps_existing_document_root_content() {
        let f = fixture();
        let site = new_site(&f, RuntimeKind::Static);
        std::fs::create_dir_all(f.root.join(&site.id).join("public")).unwrap();
        std::fs::write(f.root.join(&site.id).join("public/index.html"), "mine").unwrap();
        f.driver.create_site(&site, &noop).await.unwrap();
        assert_eq!(read(&f, &site, "public/index.html"), "mine");
        assert!(
            !f.root.join(&site.id).join("conf/php.ini").exists(),
            "static sites get no PHP config"
        );
    }

    #[tokio::test]
    async fn create_failure_cleans_up_and_records_the_error() {
        let f = fixture();
        let site = new_site(&f, RuntimeKind::PhpNginx);
        f.runner.fail_when(" pull");
        let err = f.driver.create_site(&site, &noop).await.unwrap_err();
        assert!(err.to_string().contains("mock failure"));
        assert_eq!(f.runner.count(" up -d"), 0);
        assert!(
            f.runner.count(" down ") >= 1,
            "partial stack must be torn down"
        );
        assert!(f
            .proxy
            .get_route_by_domain("shop.example.com")
            .unwrap()
            .is_none());
        let stored = f.db.get(&site.id).unwrap().unwrap();
        assert_eq!(stored.status, SiteStatus::Error);
        assert!(stored.last_error.unwrap().contains("mock failure"));
    }

    #[tokio::test]
    async fn create_fails_when_the_site_never_answers() {
        let f = fixture();
        let site = new_site(&f, RuntimeKind::Static);
        f.runner.script_ports(&[false, false]);
        let err = f.driver.create_site(&site, &noop).await.unwrap_err();
        assert!(err.to_string().contains("did not answer"));
        assert!(f
            .proxy
            .get_route_by_domain("shop.example.com")
            .unwrap()
            .is_none());
        assert_eq!(
            f.db.get(&site.id).unwrap().unwrap().status,
            SiteStatus::Error
        );
    }

    #[tokio::test]
    async fn invalid_nginx_config_blocks_creation_before_any_container_starts() {
        let f = fixture();
        let site = new_site(&f, RuntimeKind::Static);
        f.runner.fail_when("nginx -t");
        assert!(f.driver.create_site(&site, &noop).await.is_err());
        assert_eq!(f.runner.count(" up -d"), 0);
    }

    async fn running_php_site(f: &Fixture) -> Site {
        let site = new_site(f, RuntimeKind::PhpNginx);
        f.driver.create_site(&site, &noop).await.unwrap();
        f.db.get(&site.id).unwrap().unwrap()
    }

    #[tokio::test]
    async fn switch_runtime_changes_only_the_requested_version() {
        let f = fixture();
        let current = running_php_site(&f).await;
        let target = SiteRuntimeUpdate {
            php_version: Some("8.4".into()),
            ..Default::default()
        }
        .apply_to(&current)
        .unwrap();
        f.runner.calls.lock().unwrap().clear();
        f.driver
            .switch_runtime(&current, &target, &noop)
            .await
            .unwrap();

        let compose = read(&f, &current, "docker-compose.yml");
        assert!(compose.contains("php:8.4-fpm-alpine") && compose.contains("nginx:1.26-alpine"));
        let stored = f.db.get(&current.id).unwrap().unwrap();
        assert_eq!(
            (stored.php_version.as_deref(), stored.nginx_version.as_str()),
            (Some("8.4"), "1.26")
        );
        assert_eq!(
            (stored.status, stored.last_error),
            (SiteStatus::Running, None)
        );
        let calls = f.runner.calls();
        assert!(
            calls.iter().position(|c| c.contains(" pull"))
                < calls.iter().position(|c| c.contains(" up -d"))
        );
    }

    #[tokio::test]
    async fn switch_runtime_validation_failure_leaves_old_stack_and_files_untouched() {
        let f = fixture();
        let current = running_php_site(&f).await;
        let before = read(&f, &current, "docker-compose.yml");
        let target = SiteRuntimeUpdate {
            nginx_version: Some("1.27".into()),
            ..Default::default()
        }
        .apply_to(&current)
        .unwrap();
        f.runner.calls.lock().unwrap().clear();
        f.runner.fail_when("nginx -t");

        let err = f
            .driver
            .switch_runtime(&current, &target, &noop)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("nginx configuration test failed"));
        assert_eq!(
            read(&f, &current, "docker-compose.yml"),
            before,
            "files restored"
        );
        assert_eq!(
            f.runner.count(" up -d"),
            0,
            "running containers never touched"
        );
        let stored = f.db.get(&current.id).unwrap().unwrap();
        assert_eq!(stored.nginx_version, "1.26");
        assert_eq!(stored.status, SiteStatus::Running);
        assert!(stored.last_error.unwrap().contains("rejected"));
    }

    #[tokio::test]
    async fn switch_runtime_health_failure_rolls_back_to_the_old_runtime() {
        let f = fixture();
        let current = running_php_site(&f).await;
        let before = read(&f, &current, "docker-compose.yml");
        let target = SiteRuntimeUpdate {
            php_version: Some("8.1".into()),
            ..Default::default()
        }
        .apply_to(&current)
        .unwrap();
        f.runner.calls.lock().unwrap().clear();
        // New stack never answers (2 attempts), the restored one does.
        f.runner.script_ports(&[false, false, true]);

        let err = f
            .driver
            .switch_runtime(&current, &target, &noop)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rolled back"));
        assert_eq!(read(&f, &current, "docker-compose.yml"), before);
        assert_eq!(
            f.runner.count(" up -d"),
            2,
            "new stack, then the old one again"
        );
        let stored = f.db.get(&current.id).unwrap().unwrap();
        assert_eq!(stored.php_version.as_deref(), Some("8.3"));
        assert_eq!(stored.status, SiteStatus::Running);
        assert!(stored.last_error.unwrap().contains("rolled back"));
    }

    #[tokio::test]
    async fn failed_rollback_marks_the_site_as_error() {
        let f = fixture();
        let current = running_php_site(&f).await;
        let target = SiteRuntimeUpdate {
            php_version: Some("8.1".into()),
            ..Default::default()
        }
        .apply_to(&current)
        .unwrap();
        f.runner.script_ports(&[false, false, false, false]);
        let err = f
            .driver
            .switch_runtime(&current, &target, &noop)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rollback failed"));
        assert_eq!(
            f.db.get(&current.id).unwrap().unwrap().status,
            SiteStatus::Error
        );
    }

    #[tokio::test]
    async fn switch_runtime_preserves_operator_settings() {
        let f = fixture();
        let current = running_php_site(&f).await;
        let dir = f.root.join(&current.id);
        std::fs::write(
            dir.join("conf/wadm-php-settings.json"),
            serde_json::to_string(&PhpSettings {
                memory_limit: "512M".into(),
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.join("conf/wadm-custom-nginx.conf"),
            "location /ping { return 200; }",
        )
        .unwrap();
        let target = SiteRuntimeUpdate {
            php_version: Some("8.2".into()),
            ..Default::default()
        }
        .apply_to(&current)
        .unwrap();
        f.driver
            .switch_runtime(&current, &target, &noop)
            .await
            .unwrap();
        assert!(read(&f, &current, "conf/php.ini").contains("memory_limit = 512M"));
        assert!(read(&f, &current, "conf/nginx.conf").contains("location /ping"));
    }

    #[tokio::test]
    async fn start_stop_restart_update_status() {
        let f = fixture();
        let site = running_php_site(&f).await;
        f.driver.stop_site(&site, &noop).await.unwrap();
        assert_eq!(
            f.db.get(&site.id).unwrap().unwrap().status,
            SiteStatus::Stopped
        );
        f.driver.start_site(&site, &noop).await.unwrap();
        assert_eq!(
            f.db.get(&site.id).unwrap().unwrap().status,
            SiteStatus::Running
        );
        f.driver.restart_site(&site, &noop).await.unwrap();
        assert_eq!(
            f.db.get(&site.id).unwrap().unwrap().status,
            SiteStatus::Running
        );

        f.runner.fail_when(" restart");
        assert!(f.driver.restart_site(&site, &noop).await.is_err());
        assert_eq!(
            f.db.get(&site.id).unwrap().unwrap().status,
            SiteStatus::Error
        );
    }

    #[tokio::test]
    async fn delete_site_can_keep_or_purge_files() {
        let f = fixture();
        let site = running_php_site(&f).await;
        std::fs::write(f.root.join(&site.id).join("public/keep.txt"), "x").unwrap();
        f.driver.delete_site(&site, false, &noop).await.unwrap();
        assert!(f.root.join(&site.id).join("public/keep.txt").exists());
        assert!(!f.root.join(&site.id).join("conf").exists());
        assert!(f.db.get(&site.id).unwrap().is_none());
        assert!(f
            .proxy
            .get_route_by_domain("shop.example.com")
            .unwrap()
            .is_none());
        assert!(f.runner.count("down -v") >= 1);

        let f2 = fixture();
        let site2 = running_php_site(&f2).await;
        f2.driver.delete_site(&site2, true, &noop).await.unwrap();
        assert!(!f2.root.join(&site2.id).exists());
        assert!(f2.db.get(&site2.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn delete_keeps_the_record_when_containers_cannot_be_removed() {
        let f = fixture();
        let site = running_php_site(&f).await;
        f.runner.fail_when("down -v");
        assert!(f.driver.delete_site(&site, true, &noop).await.is_err());
        assert!(f.db.get(&site.id).unwrap().is_some());
        assert!(
            f.root.join(&site.id).exists(),
            "files kept so the delete can be retried"
        );
        assert!(f
            .proxy
            .get_route_by_domain("shop.example.com")
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn rejects_ids_that_could_escape_the_sites_root() {
        let f = fixture();
        let mut site = new_site(&f, RuntimeKind::Static);
        for bad in ["../etc", "..", "", "/abs", "ABCDEF012345"] {
            site.id = bad.into();
            assert!(f.driver.create_site(&site, &noop).await.is_err(), "{bad:?}");
            assert!(
                f.driver.delete_site(&site, true, &noop).await.is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(
            f.runner.calls().len(),
            0,
            "no command may run for an invalid id"
        );
    }

    #[tokio::test]
    async fn availability_reflects_the_docker_daemon() {
        let f = fixture();
        assert!(f.driver.available().await);
        f.runner.fail_when("version");
        assert!(!f.driver.available().await);
    }

    fn config(memory: &str, custom: &str) -> SiteConfig {
        SiteConfig {
            php: PhpSettings {
                memory_limit: memory.into(),
                ..Default::default()
            },
            custom_nginx: custom.into(),
        }
    }

    #[tokio::test]
    async fn read_config_returns_defaults_until_something_is_saved() {
        let f = fixture();
        let site = running_php_site(&f).await;
        let cfg = f.driver.read_config(&site).await.unwrap();
        assert_eq!(cfg.php, PhpSettings::default());
        assert_eq!(cfg.custom_nginx, "");
    }

    #[tokio::test]
    async fn apply_config_writes_validates_and_reloads_a_running_site() {
        let f = fixture();
        let site = running_php_site(&f).await;
        let before = f.runner.calls().len();
        f.driver
            .apply_config(
                &site,
                &config("512m", "location /ping { return 200; }"),
                &noop,
            )
            .await
            .unwrap();

        assert!(read(&f, &site, "conf/php.ini").contains("memory_limit = 512M"));
        assert!(read(&f, &site, "conf/nginx.conf").contains("location /ping"));
        let cfg = f.driver.read_config(&site).await.unwrap();
        assert_eq!(cfg.php.memory_limit, "512M");
        assert_eq!(cfg.custom_nginx, "location /ping { return 200; }");

        let calls: Vec<String> = f.runner.calls().split_off(before);
        let pos = |needle: &str| calls.iter().position(|c| c.contains(needle));
        let test = pos("--entrypoint nginx nginx -t").expect("nginx -t must run");
        let reload = pos("exec -T nginx nginx -s reload").expect("nginx must reload");
        assert!(test < reload, "validate before reload: {calls:?}");
        assert!(
            pos("restart php").is_some(),
            "php-fpm picks up php.ini: {calls:?}"
        );
    }

    #[tokio::test]
    async fn apply_config_does_not_touch_containers_of_a_stopped_site() {
        let f = fixture();
        let mut site = running_php_site(&f).await;
        site.status = SiteStatus::Stopped;
        f.driver
            .apply_config(&site, &config("128M", ""), &noop)
            .await
            .unwrap();
        assert_eq!(f.runner.count("nginx -s reload"), 0);
        assert_eq!(f.runner.count("restart php"), 0);
        assert!(read(&f, &site, "conf/php.ini").contains("memory_limit = 128M"));
    }

    #[tokio::test]
    async fn apply_config_restores_files_and_reports_the_line_when_nginx_rejects_it() {
        let f = fixture();
        let site = running_php_site(&f).await;
        f.driver
            .apply_config(
                &site,
                &config("512M", "location /ok { return 200; }"),
                &noop,
            )
            .await
            .unwrap();
        let good_nginx = read(&f, &site, "conf/nginx.conf");
        let start = templates::nginx_conf(&site, None).lines().count() + 2;
        let reloads = f.runner.count("nginx -s reload");

        f.runner.fail_with_output(
            "nginx -t",
            &[
                &format!(
                    "nginx: [emerg] unknown directive \"bogus\" in /etc/nginx/conf.d/default.conf:{}",
                    start + 1
                ),
                "nginx: configuration file /etc/nginx/nginx.conf test failed",
            ],
        );
        let err = f
            .driver
            .apply_config(
                &site,
                &config("1G", "location /ok {\n  bogus on;\n}"),
                &noop,
            )
            .await
            .unwrap_err();
        match err {
            SiteError::InvalidConfig { message, line } => {
                assert!(message.contains("unknown directive"), "{message}");
                assert_eq!(line, Some(2));
            }
            other => panic!("unexpected error {other:?}"),
        }
        assert_eq!(read(&f, &site, "conf/nginx.conf"), good_nginx);
        assert!(read(&f, &site, "conf/php.ini").contains("memory_limit = 512M"));
        let saved = f.driver.read_config(&site).await.unwrap();
        assert_eq!(saved.php.memory_limit, "512M");
        assert_eq!(
            f.runner.count("nginx -s reload"),
            reloads,
            "no reload for a rejected config"
        );
        assert_eq!(
            f.db.get(&site.id).unwrap().unwrap().status,
            SiteStatus::Running
        );
    }

    #[tokio::test]
    async fn apply_config_rolls_back_when_the_live_reload_fails() {
        let f = fixture();
        let site = running_php_site(&f).await;
        f.runner.fail_when("nginx -s reload");
        let err = f
            .driver
            .apply_config(&site, &config("512M", "location /x { return 204; }"), &noop)
            .await
            .unwrap_err();
        assert!(matches!(err, SiteError::Driver(_)), "{err:?}");
        assert!(!read(&f, &site, "conf/nginx.conf").contains("location /x"));
        assert!(read(&f, &site, "conf/php.ini").contains("memory_limit = 256M"));
        assert!(
            f.runner.count("nginx -s reload") >= 2,
            "old config is reloaded again"
        );
    }

    #[tokio::test]
    async fn apply_config_rejects_invalid_input_before_running_anything() {
        let f = fixture();
        let site = running_php_site(&f).await;
        let before = f.runner.calls().len();
        let err = f
            .driver
            .apply_config(&site, &config("lots", ""), &noop)
            .await
            .unwrap_err();
        assert!(matches!(err, SiteError::InvalidConfig { .. }));
        let err = f
            .driver
            .apply_config(&site, &config("256M", "include /etc/passwd;"), &noop)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SiteError::InvalidConfig { line: Some(1), .. }
        ));
        assert_eq!(f.runner.calls().len(), before);
    }

    #[tokio::test]
    async fn read_logs_returns_the_tail_and_tolerates_missing_files() {
        let f = fixture();
        let site = running_php_site(&f).await;
        assert_eq!(
            f.driver
                .read_logs(&site, LogKind::Access, 10)
                .await
                .unwrap(),
            ""
        );
        let logs = f.root.join(&site.id).join("logs");
        let body: String = (1..=500).map(|i| format!("line {i}\n")).collect();
        std::fs::write(logs.join("access.log"), body).unwrap();
        let tail = f.driver.read_logs(&site, LogKind::Access, 3).await.unwrap();
        assert_eq!(tail, "line 498\nline 499\nline 500");
        // The request is clamped, never unbounded.
        let all = f
            .driver
            .read_logs(&site, LogKind::Access, usize::MAX)
            .await
            .unwrap();
        assert_eq!(all.lines().count(), 500);
    }

    #[tokio::test]
    async fn read_logs_only_reads_the_end_of_huge_files() {
        let f = fixture();
        let site = running_php_site(&f).await;
        let path = f.root.join(&site.id).join("logs/error.log");
        let big = "x".repeat(1000) + "\n";
        std::fs::write(&path, big.repeat(2000)).unwrap(); // ~2 MB
        let out = f
            .driver
            .read_logs(&site, LogKind::Error, 5000)
            .await
            .unwrap();
        assert!(out.len() <= 512 * 1024, "{}", out.len());
        assert!(
            out.lines().all(|l| l.len() == 1000),
            "partial first line dropped"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_logs_refuses_symlinked_log_files() {
        let f = fixture();
        let site = running_php_site(&f).await;
        let logs = f.root.join(&site.id).join("logs");
        std::os::unix::fs::symlink("/etc/passwd", logs.join("php-error.log")).unwrap();
        assert!(f
            .driver
            .read_logs(&site, LogKind::PhpFpm, 10)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn aliases_sync_proxy_routes_on_create_switch_and_delete() {
        let f = fixture();
        let req = SiteCreateRequest {
            domain: "shop.example.com".into(),
            aliases: vec!["www.shop.example.com".into(), "store.example.com".into()],
            runtime_kind: RuntimeKind::Static,
            nginx_version: Some("1.26".into()),
            php_version: None,
            memory_limit_mb: None,
            cpus: None,
        };
        let site = register_site(&f.db, &f.proxy, &req.validate().unwrap()).unwrap();
        f.driver.create_site(&site, &noop).await.unwrap();

        assert!(read(&f, &site, "conf/nginx.conf")
            .contains("server_name shop.example.com www.shop.example.com store.example.com;"));
        let r0 = f
            .proxy
            .get_route_by_domain("www.shop.example.com")
            .unwrap()
            .unwrap();
        assert_eq!(
            r0.app_id,
            format!("{}-alias-0", site_route_app_id(&site.id))
        );
        let r1 = f
            .proxy
            .get_route_by_domain("store.example.com")
            .unwrap()
            .unwrap();
        assert_eq!(
            r1.app_id,
            format!("{}-alias-1", site_route_app_id(&site.id))
        );

        // Switch aliases: drop store.example.com and add outlet.example.com
        let current = f.db.get(&site.id).unwrap().unwrap();
        let target = SiteRuntimeUpdate {
            aliases: Some(vec!["outlet.example.com".into()]),
            ..Default::default()
        }
        .apply_to(&current)
        .unwrap();
        f.driver
            .switch_runtime(&current, &target, &noop)
            .await
            .unwrap();

        assert!(f
            .proxy
            .get_route_by_domain("www.shop.example.com")
            .unwrap()
            .is_none());
        assert!(f
            .proxy
            .get_route_by_domain("store.example.com")
            .unwrap()
            .is_none());
        assert!(f
            .proxy
            .get_route_by_domain("outlet.example.com")
            .unwrap()
            .is_some());
        assert!(f
            .proxy
            .get_route_by_domain("shop.example.com")
            .unwrap()
            .is_some());
        assert!(read(&f, &site, "conf/nginx.conf")
            .contains("server_name shop.example.com outlet.example.com;"));

        // Delete removes primary + remaining alias routes
        f.driver.delete_site(&target, true, &noop).await.unwrap();
        assert!(f
            .proxy
            .get_route_by_domain("shop.example.com")
            .unwrap()
            .is_none());
        assert!(f
            .proxy
            .get_route_by_domain("outlet.example.com")
            .unwrap()
            .is_none());
    }
}
