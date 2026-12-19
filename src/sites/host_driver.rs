//! Host-native backend: one standalone `nginx` (+ optional `php-fpm` Unix-socket pool) process
//! pair per site under `<data dir>/sites/<id>/`, fronted by the panel's reverse proxy.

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

const NGINX_CONF: &str = "conf/nginx.conf";
const FPM_POOL: &str = "conf/fpm-pool.conf";
const NGINX_PID: &str = "run/nginx.pid";
const FPM_PID: &str = "run/php-fpm.pid";
const FPM_SOCK: &str = "run/php-fpm.sock";
/// Operator-edited state that must survive regenerating the managed files.
const PHP_SETTINGS_FILE: &str = "conf/wadm-php-settings.json";
const CUSTOM_NGINX_FILE: &str = "conf/wadm-custom-nginx.conf";
/// Everything a failed update must be able to put back, operator edits included.
const MANAGED_FILES: [&str; 4] = [NGINX_CONF, FPM_POOL, PHP_SETTINGS_FILE, CUSTOM_NGINX_FILE];
/// Largest tail of a log file that is read into memory.
const MAX_LOG_READ_BYTES: u64 = 512 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Executes host binaries (`nginx`, `php-fpm*`, `kill`); abstracted so the driver can be tested
/// without spawning real daemons.
#[async_trait]
pub trait HostCommandRunner: Send + Sync {
    /// Whether `bin` is executable on this host (absolute path or on `PATH`).
    fn which(&self, bin: &str) -> bool;
    /// Runs `bin <args>` in `cwd`, forwarding every output line to `log`.
    async fn run(
        &self,
        bin: &str,
        args: &[String],
        cwd: Option<&Path>,
        log: LogFn<'_>,
    ) -> Result<(), String>;
    /// Whether something accepts TCP connections on `127.0.0.1:<port>`.
    async fn port_open(&self, port: u16) -> bool;
}

pub struct RealHostRunner;

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[async_trait]
impl HostCommandRunner for RealHostRunner {
    fn which(&self, bin: &str) -> bool {
        if bin.is_empty() || bin.chars().any(char::is_control) {
            return false;
        }
        if bin.contains('/') {
            return is_executable_file(Path::new(bin));
        }
        let Some(path_var) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&path_var).any(|dir| is_executable_file(&dir.join(bin)))
    }

    async fn run(
        &self,
        bin: &str,
        args: &[String],
        cwd: Option<&Path>,
        log: LogFn<'_>,
    ) -> Result<(), String> {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(args);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to start {bin}: {e}"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("{bin} stdout unavailable"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| format!("{bin} stderr unavailable"))?;

        let exec = async {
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
                Err(format!("{bin} exited with {status}"))
            } else {
                Err(last)
            }
        };
        tokio::time::timeout(COMMAND_TIMEOUT, exec)
            .await
            .map_err(|_| format!("{bin} command timed out"))?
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

/// Contents of the managed files before a rewrite, so a failed update can be undone exactly.
struct Snapshot(Vec<(&'static str, Option<Vec<u8>>)>);

fn driver_err(e: impl std::fmt::Display) -> SiteError {
    SiteError::Driver(e.to_string())
}

/// Maps an Nginx error line referencing `nginx.conf:<line>` (or `default.conf:<line>`) into a
/// 1-based line inside the custom Nginx snippet starting at `custom_start` (1-based line in the
/// generated file).
pub fn parse_nginx_error_line(output: &[String], custom_start: usize) -> Option<u32> {
    if let Some(found) = output.iter().find_map(|l| {
        let rest = l.split("nginx.conf:").nth(1)?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let abs: usize = digits.parse().ok()?;
        Some(abs)
    }) {
        return found.checked_sub(custom_start).map(|n| (n + 1) as u32);
    }
    config::custom_error_line(output, custom_start)
}

fn host_log_file_name(kind: LogKind) -> &'static str {
    match kind {
        LogKind::Access => "access.log",
        LogKind::Error => "error.log",
        LogKind::PhpFpm => "php-fpm.log",
    }
}

pub struct HostFpmSiteDriver {
    root: PathBuf,
    db: Arc<SitesDatabase>,
    proxy: Arc<ProxyDatabase>,
    runner: Arc<dyn HostCommandRunner>,
    health_attempts: u32,
    health_interval: Duration,
}

impl HostFpmSiteDriver {
    pub fn new(root: PathBuf, db: Arc<SitesDatabase>, proxy: Arc<ProxyDatabase>) -> Self {
        Self::with_runner(root, db, proxy, Arc::new(RealHostRunner))
    }

    pub fn with_runner(
        root: PathBuf,
        db: Arc<SitesDatabase>,
        proxy: Arc<ProxyDatabase>,
        runner: Arc<dyn HostCommandRunner>,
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

    pub fn with_health_config(mut self, attempts: u32, interval: Duration) -> Self {
        self.health_attempts = attempts.max(1);
        self.health_interval = interval;
        self
    }

    /// `<root>/<id>`; the id is validated so it can never escape `root`.
    pub fn site_dir(&self, site_id: &str) -> Result<PathBuf, SiteError> {
        if !super::is_valid_site_id(site_id) {
            return Err(SiteError::Driver("invalid site id".into()));
        }
        Ok(self.root.join(site_id))
    }

    fn resolve_php_fpm_bin(&self, version: &str) -> Result<String, SiteError> {
        let candidates = [
            format!("php-fpm{version}"),
            format!("/usr/sbin/php-fpm{version}"),
            "php-fpm".to_string(),
        ];
        candidates
            .into_iter()
            .find(|bin| self.runner.which(bin))
            .ok_or_else(|| SiteError::Driver(format!("no php-fpm binary found for PHP {version}")))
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

    async fn write_layout(&self, site: &Site) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        for sub in [
            "public",
            "conf",
            "logs",
            "run",
            "run/body",
            "run/proxy",
            "run/fastcgi",
        ] {
            tokio::fs::create_dir_all(dir.join(sub))
                .await
                .map_err(|e| driver_err(format!("create {sub}: {e}")))?;
        }
        let (php_settings, custom) = self.load_custom(&dir).await;
        Self::write_file(
            &dir.join(NGINX_CONF),
            &templates::host_nginx_conf(site, &dir, custom.as_deref()),
        )
        .await?;
        if site.runtime_kind == RuntimeKind::PhpNginx {
            Self::write_file(
                &dir.join(FPM_POOL),
                &templates::host_fpm_pool_conf(site, &dir, &php_settings),
            )
            .await?;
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

    async fn validate_config(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        let nginx_conf = dir.join(NGINX_CONF).display().to_string();
        log("Validating Nginx configuration (nginx -t)");
        self.runner
            .run(
                "nginx",
                &["-t".into(), "-c".into(), nginx_conf],
                Some(&dir),
                log,
            )
            .await
            .map_err(|e| SiteError::Driver(format!("nginx configuration test failed: {e}")))?;
        if site.runtime_kind == RuntimeKind::PhpNginx {
            let ver = site
                .php_version
                .as_deref()
                .ok_or_else(|| SiteError::InvalidRuntime("PHP site missing php_version".into()))?;
            let bin = self.resolve_php_fpm_bin(ver)?;
            let fpm_conf = dir.join(FPM_POOL).display().to_string();
            log(&format!(
                "Validating PHP-FPM configuration ({bin} -t -y {fpm_conf})"
            ));
            self.runner
                .run(&bin, &["-t".into(), "-y".into(), fpm_conf], Some(&dir), log)
                .await
                .map_err(|e| {
                    SiteError::Driver(format!("php-fpm configuration test failed: {e}"))
                })?;
        }
        Ok(())
    }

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
            output
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(line.to_string());
            log(line);
        };
        match self.validate_config(site, &collect).await {
            Ok(()) => Ok(()),
            Err(SiteError::Driver(msg)) => {
                let mut lines = output.into_inner().unwrap_or_else(|e| e.into_inner());
                if lines.is_empty() && !msg.is_empty() {
                    lines.push(msg.clone());
                }
                let start = templates::host_nginx_conf(site, &dir, None).lines().count() + 1;
                let detail = lines
                    .iter()
                    .find(|l| l.contains("[emerg]") || l.contains("ERROR:"))
                    .cloned()
                    .unwrap_or(msg);
                Err(SiteError::InvalidConfig {
                    message: detail,
                    line: parse_nginx_error_line(&lines, start),
                })
            }
            Err(e) => Err(e),
        }
    }

    async fn start_php_fpm(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        let ver = site
            .php_version
            .as_deref()
            .ok_or_else(|| SiteError::InvalidRuntime("PHP site missing php_version".into()))?;
        let bin = self.resolve_php_fpm_bin(ver)?;
        let fpm_conf = dir.join(FPM_POOL).display().to_string();
        log(&format!("Starting PHP-FPM ({bin})"));
        self.runner
            .run(&bin, &["-y".into(), fpm_conf], Some(&dir), log)
            .await
            .map_err(SiteError::Driver)
    }

    async fn stop_php_fpm(&self, dir: &Path, log: LogFn<'_>) {
        let pid_path = dir.join(FPM_PID);
        match tokio::fs::symlink_metadata(&pid_path).await {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                if let Ok(raw) = tokio::fs::read_to_string(&pid_path).await {
                    if let Ok(pid) = raw.trim().parse::<u32>() {
                        if pid > 0 {
                            log(&format!("Stopping PHP-FPM (pid {pid})"));
                            let _ = self
                                .runner
                                .run("kill", &["-TERM".into(), pid.to_string()], None, log)
                                .await;
                        }
                    }
                }
                let _ = tokio::fs::remove_file(&pid_path).await;
            }
            _ => {}
        }
        let _ = tokio::fs::remove_file(dir.join(FPM_SOCK)).await;
    }

    async fn start_nginx(&self, dir: &Path, log: LogFn<'_>) -> Result<(), SiteError> {
        let nginx_conf = dir.join(NGINX_CONF).display().to_string();
        log("Starting Nginx");
        self.runner
            .run("nginx", &["-c".into(), nginx_conf], Some(dir), log)
            .await
            .map_err(SiteError::Driver)
    }

    async fn reload_nginx(&self, dir: &Path, log: LogFn<'_>) -> Result<(), SiteError> {
        let nginx_conf = dir.join(NGINX_CONF).display().to_string();
        log("Reloading Nginx");
        self.runner
            .run(
                "nginx",
                &["-c".into(), nginx_conf, "-s".into(), "reload".into()],
                Some(dir),
                log,
            )
            .await
            .map_err(SiteError::Driver)
    }

    async fn stop_nginx(&self, dir: &Path, log: LogFn<'_>) {
        let conf_path = dir.join(NGINX_CONF);
        if tokio::fs::try_exists(&conf_path).await.unwrap_or(false) {
            log("Stopping Nginx");
            let _ = self
                .runner
                .run(
                    "nginx",
                    &[
                        "-c".into(),
                        conf_path.display().to_string(),
                        "-s".into(),
                        "quit".into(),
                    ],
                    Some(dir),
                    log,
                )
                .await;
        }
        let _ = tokio::fs::remove_file(dir.join(NGINX_PID)).await;
    }

    async fn stop_processes(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        self.stop_nginx(&dir, log).await;
        if site.runtime_kind == RuntimeKind::PhpNginx {
            self.stop_php_fpm(&dir, log).await;
        }
        Ok(())
    }

    async fn reload_running(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        self.reload_nginx(&dir, log).await?;
        if site.runtime_kind == RuntimeKind::PhpNginx {
            self.stop_php_fpm(&dir, log).await;
            self.start_php_fpm(site, log).await?;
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

    async fn bring_up(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        let dir = self.site_dir(&site.id)?;
        if site.runtime_kind == RuntimeKind::PhpNginx {
            self.start_php_fpm(site, log).await?;
        }
        if let Err(e) = self.start_nginx(&dir, log).await {
            if site.runtime_kind == RuntimeKind::PhpNginx {
                self.stop_php_fpm(&dir, log).await;
            }
            return Err(e);
        }
        if !self.wait_healthy(site.local_port, log).await {
            return Err(SiteError::Driver(format!(
                "site did not answer on 127.0.0.1:{}",
                site.local_port
            )));
        }
        Ok(())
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
}

#[async_trait]
impl SiteRuntimeDriver for HostFpmSiteDriver {
    async fn available(&self) -> bool {
        self.runner.which("nginx")
    }

    async fn create_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        let result: Result<(), SiteError> = async {
            log(&format!("Creating host site {} ({})", site.domain, site.id));
            self.write_layout(site).await?;
            self.write_placeholder(site).await?;
            self.validate_config(site, log).await?;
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
                let _ = self.stop_processes(site, log).await;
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
                let _ = self.stop_processes(site, log).await;
                self.fail(&site.id, &e);
                Err(e)
            }
        }
    }

    async fn stop_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        self.stop_processes(site, log).await?;
        self.db.set_status(&site.id, SiteStatus::Stopped, None)?;
        Ok(())
    }

    async fn restart_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        self.stop_processes(site, log).await?;
        match self.bring_up(site, log).await {
            Ok(()) => Ok(self.db.set_status(&site.id, SiteStatus::Running, None)?),
            Err(e) => {
                let _ = self.stop_processes(site, log).await;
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

        // Phase 1: write and validate while the current processes keep serving traffic.
        let prepared: Result<(), SiteError> = async {
            log("Writing new host runtime configuration");
            self.write_layout(target).await?;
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

        // Phase 2: swap processes and verify health; roll back on failure.
        log("Switching host runtime processes");
        let _ = self.stop_processes(current, log).await;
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
                let _ = self.stop_processes(target, log).await;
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
        let path = self
            .site_dir(&site.id)?
            .join("logs")
            .join(host_log_file_name(kind));
        // A site's own code must not be able to point a log at some other file on the host.
        match tokio::fs::symlink_metadata(&path).await {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(SiteError::Driver("log file is not a regular file".into()));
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
        self.stop_processes(site, log).await?;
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
            for sub in ["conf", "logs", "run"] {
                let _ = tokio::fs::remove_dir_all(dir.join(sub)).await;
            }
        }
        self.db.delete(&site.id)?;
        log("Site deleted");
        Ok(())
    }
}

/// Configured backend mode parsed from `WADM_SITES_DRIVER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SitesDriverMode {
    Container,
    Host,
    Auto,
}

impl SitesDriverMode {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "container" => Self::Container,
            "host" => Self::Host,
            _ => Self::Auto,
        }
    }

    pub fn from_env() -> Self {
        std::env::var("WADM_SITES_DRIVER")
            .map(|v| Self::parse(&v))
            .unwrap_or(Self::Auto)
    }
}

/// Selects the container driver when available and falls back to the host driver otherwise.
pub struct AutoSiteDriver {
    container: Arc<dyn SiteRuntimeDriver>,
    host: Arc<dyn SiteRuntimeDriver>,
}

impl AutoSiteDriver {
    pub fn new(container: Arc<dyn SiteRuntimeDriver>, host: Arc<dyn SiteRuntimeDriver>) -> Self {
        Self { container, host }
    }

    async fn select(&self) -> Result<&dyn SiteRuntimeDriver, SiteError> {
        if self.container.available().await {
            Ok(self.container.as_ref())
        } else if self.host.available().await {
            Ok(self.host.as_ref())
        } else {
            Err(SiteError::Driver(
                "neither container nor host site runtime is available".into(),
            ))
        }
    }
}

#[async_trait]
impl SiteRuntimeDriver for AutoSiteDriver {
    async fn available(&self) -> bool {
        self.container.available().await || self.host.available().await
    }

    async fn create_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        self.select().await?.create_site(site, log).await
    }

    async fn start_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        self.select().await?.start_site(site, log).await
    }

    async fn stop_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        self.select().await?.stop_site(site, log).await
    }

    async fn restart_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        self.select().await?.restart_site(site, log).await
    }

    async fn switch_runtime(
        &self,
        current: &Site,
        target: &Site,
        log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        self.select()
            .await?
            .switch_runtime(current, target, log)
            .await
    }

    async fn read_config(&self, site: &Site) -> Result<SiteConfig, SiteError> {
        self.select().await?.read_config(site).await
    }

    async fn apply_config(
        &self,
        site: &Site,
        config: &SiteConfig,
        log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        self.select().await?.apply_config(site, config, log).await
    }

    async fn read_logs(
        &self,
        site: &Site,
        kind: LogKind,
        max_lines: usize,
    ) -> Result<String, SiteError> {
        self.select().await?.read_logs(site, kind, max_lines).await
    }

    async fn delete_site(
        &self,
        site: &Site,
        purge_files: bool,
        log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        self.select()
            .await?
            .delete_site(site, purge_files, log)
            .await
    }
}
