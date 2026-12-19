//! REST API for sites with per-site PHP/Nginx runtimes.
//!
//! Reads are open to every authenticated role; every mutation needs Operator or Admin, is
//! validated against the runtime catalog, runs as a `JobManager` job (returning a `job_id` for
//! SSE progress) and leaves an audit trail.

use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::audit::AuditLogger;
use crate::auth::AuthenticatedUser;
use crate::jobs::{JobManager, JobTaskPayload, SiteOp};
use crate::proxy::ProxyDatabase;
use crate::sites::catalog::RuntimeCatalog;
use crate::sites::config::{LogKind, DEFAULT_LOG_LINES};
use crate::sites::registry::{ensure_aliases_available, register_site};
use crate::sites::{
    is_valid_site_id, Site, SiteConfig, SiteCreateRequest, SiteError, SiteRuntimeDriver,
    SiteRuntimeUpdate, SiteStatus, SitesDatabase,
};

/// Shared handles of the sites subsystem.
pub struct SitesState {
    pub db: Arc<SitesDatabase>,
    pub proxy: Arc<ProxyDatabase>,
    pub driver: Arc<dyn SiteRuntimeDriver>,
    /// Serializes "check busy + mark busy" so two requests cannot start overlapping operations.
    op_lock: Mutex<()>,
    /// Directory holding one folder per site; lets operators be pointed at a site's files.
    sites_root: Option<PathBuf>,
}

impl SitesState {
    pub fn new(
        db: Arc<SitesDatabase>,
        proxy: Arc<ProxyDatabase>,
        driver: Arc<dyn SiteRuntimeDriver>,
    ) -> Self {
        Self {
            db,
            proxy,
            driver,
            op_lock: Mutex::new(()),
            sites_root: None,
        }
    }

    pub fn with_sites_root(mut self, root: PathBuf) -> Self {
        self.sites_root = Some(root);
        self
    }

    fn docroot(&self, site: &Site) -> Option<String> {
        let root = self.sites_root.as_ref()?;
        is_valid_site_id(&site.id).then(|| {
            root.join(&site.id)
                .join("public")
                .to_string_lossy()
                .into_owned()
        })
    }

    /// Sites left `creating`/`updating` by a crash or restart can no longer be progressing;
    /// flag them so the operator can retry or delete them. Returns how many were fixed.
    pub fn recover_interrupted(&self) -> usize {
        let Ok(sites) = self.db.list() else { return 0 };
        sites
            .iter()
            .filter(|s| matches!(s.status, SiteStatus::Creating | SiteStatus::Updating))
            .filter(|s| {
                self.db
                    .set_status(
                        &s.id,
                        SiteStatus::Error,
                        Some("Interrupted by a panel restart"),
                    )
                    .is_ok()
            })
            .count()
    }
}

/// A site as the API returns it. `docroot` is only revealed to operators and admins.
#[derive(Serialize)]
struct SiteView {
    #[serde(flatten)]
    site: Site,
    #[serde(skip_serializing_if = "Option::is_none")]
    docroot: Option<String>,
}

fn ssl_config_covers_domain(cfg: &crate::ssl::SslConfig, domain: &str) -> bool {
    if !cfg.enabled {
        return false;
    }
    let Some(cert_domain) = cfg.domain.as_deref() else {
        return false;
    };
    crate::ssl::domain_matches_pattern(cert_domain, domain)
}

fn ssl_covers_domain(
    ssl_db: &Option<web::Data<Arc<crate::ssl::SslDatabase>>>,
    domain: &str,
) -> bool {
    let Some(db) = ssl_db.as_ref() else {
        return false;
    };
    let Ok(cfg) = db.get_config() else {
        return false;
    };
    if ssl_config_covers_domain(&cfg, domain) {
        return true;
    }
    if !cfg.enabled {
        return false;
    }
    db.list_certificates()
        .map(|certs| {
            certs
                .iter()
                .any(|c| crate::ssl::domain_matches_pattern(&c.domain, domain))
        })
        .unwrap_or(false)
}

fn view(state: &SitesState, user: &AuthenticatedUser, ssl_covered: bool, site: &Site) -> SiteView {
    let mut out = site.clone();
    out.ssl_enabled = out.ssl_enabled || ssl_covered;
    SiteView {
        docroot: user
            .require_operator()
            .is_ok()
            .then(|| state.docroot(&out))
            .flatten(),
        site: out,
    }
}

fn error_response(err: &SiteError) -> HttpResponse {
    match err {
        SiteError::InvalidDomain(_)
        | SiteError::InvalidRuntime(_)
        | SiteError::InvalidResources(_) => {
            HttpResponse::BadRequest().json(json!({ "error": err.to_string() }))
        }
        SiteError::InvalidConfig { message, line } => HttpResponse::BadRequest().json(json!({
            "error": err.to_string(),
            "detail": message,
            "line": line,
        })),
        SiteError::DuplicateDomain(_) => {
            HttpResponse::Conflict().json(json!({ "error": err.to_string() }))
        }
        SiteError::NotFound => HttpResponse::NotFound().json(json!({ "error": err.to_string() })),
        SiteError::DockerUnavailable => HttpResponse::ServiceUnavailable().json(json!({
            "error": err.to_string(),
            "fix": "Install and start Docker (Docker page), then try again."
        })),
        SiteError::Driver(msg) | SiteError::Storage(msg) => {
            log::error!("sites API failure: {msg}");
            HttpResponse::InternalServerError()
                .json(json!({ "error": "Internal error while handling the site request" }))
        }
    }
}

fn require_operator(
    user: &AuthenticatedUser,
    audit: &AuditLogger,
    action: &str,
    resource: Option<&str>,
) -> Option<HttpResponse> {
    if user.require_operator().is_err() {
        audit.log_denied(user, action, resource, Some("Requires Operator role"));
        return Some(
            HttpResponse::Forbidden().json(json!({ "error": "Insufficient permissions" })),
        );
    }
    None
}

fn audit_ok(
    audit: &AuditLogger,
    user: &AuthenticatedUser,
    action: &str,
    site: &Site,
    detail: &str,
) {
    audit.log(
        &user.username,
        user.role.as_str(),
        action,
        Some(&site.domain),
        &user.client_ip,
        "SUCCESS",
        Some(detail),
    );
}

fn audit_failed(
    audit: &AuditLogger,
    user: &AuthenticatedUser,
    action: &str,
    resource: &str,
    why: &str,
) {
    audit.log(
        &user.username,
        user.role.as_str(),
        action,
        Some(resource),
        &user.client_ip,
        "FAILED",
        Some(why),
    );
}

fn load_site(state: &SitesState, id: &str) -> Result<Site, SiteError> {
    if !is_valid_site_id(id) {
        return Err(SiteError::NotFound);
    }
    state.db.get(id)?.ok_or(SiteError::NotFound)
}

/// Marks the site `updating` unless another operation is already in flight.
fn begin_operation(state: &SitesState, site: &Site) -> Result<Site, Box<HttpResponse>> {
    let _guard = state.op_lock.lock().unwrap_or_else(|e| e.into_inner());
    let fresh = load_site(state, &site.id).map_err(|e| Box::new(error_response(&e)))?;
    if matches!(fresh.status, SiteStatus::Creating | SiteStatus::Updating) {
        return Err(Box::new(HttpResponse::Conflict().json(json!({
            "error": format!("Site is busy ({}); wait for the current operation to finish", fresh.status.as_str())
        }))));
    }
    state
        .db
        .set_status(&fresh.id, SiteStatus::Updating, None)
        .map_err(|e| Box::new(error_response(&e)))?;
    Ok(fresh)
}

/// Puts the pre-operation status back when the job could not even be queued.
fn abort_operation(state: &SitesState, before: &Site) {
    if let Err(e) = state
        .db
        .set_status(&before.id, before.status, before.last_error.as_deref())
    {
        log::error!("failed to restore status of site {}: {e}", before.id);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_operation(
    state: &SitesState,
    jobs: &JobManager,
    audit: &AuditLogger,
    user: &AuthenticatedUser,
    action: &str,
    job_type: &str,
    before: Site,
    target: Option<Site>,
    op: SiteOp,
    detail: String,
) -> HttpResponse {
    let payload = JobTaskPayload::SiteOp {
        driver: state.driver.clone(),
        site: Box::new(before.clone()),
        target: target.map(Box::new),
        op,
    };
    match jobs.enqueue_job(job_type, payload).await {
        Ok(job_id) => {
            audit_ok(
                audit,
                user,
                action,
                &before,
                &format!("{detail} (job {job_id})"),
            );
            let site = state.db.get(&before.id).ok().flatten().unwrap_or(before);
            HttpResponse::Accepted().json(json!({ "job_id": job_id, "site": site }))
        }
        Err(e) => {
            abort_operation(state, &before);
            audit_failed(audit, user, action, &before.domain, &e);
            log::error!("failed to queue {job_type} for site {}: {e}", before.id);
            HttpResponse::InternalServerError()
                .json(json!({ "error": "Failed to queue the operation" }))
        }
    }
}

pub async fn get_runtimes(state: web::Data<SitesState>) -> impl Responder {
    let docker = state.driver.available().await;
    let catalog = RuntimeCatalog::current();
    HttpResponse::Ok().json(json!({
        "nginx": catalog.nginx,
        "php": catalog.php,
        "default_nginx": catalog.default_nginx,
        "default_php": catalog.default_php,
        "docker_available": docker,
    }))
}

pub async fn list_sites(
    user: AuthenticatedUser,
    state: web::Data<SitesState>,
    ssl_db: Option<web::Data<Arc<crate::ssl::SslDatabase>>>,
) -> impl Responder {
    let ssl_cfg = ssl_db.as_ref().and_then(|db| db.get_config().ok());
    let domain_certs = ssl_db
        .as_ref()
        .filter(|_| ssl_cfg.as_ref().is_some_and(|c| c.enabled))
        .and_then(|db| db.list_certificates().ok())
        .unwrap_or_default();
    match state.db.list() {
        Ok(sites) => HttpResponse::Ok().json(
            sites
                .iter()
                .map(|s| {
                    let covered_by_panel = ssl_cfg
                        .as_ref()
                        .is_some_and(|cfg| ssl_config_covers_domain(cfg, &s.domain));
                    let covered_by_domain_cert = domain_certs
                        .iter()
                        .any(|c| crate::ssl::domain_matches_pattern(&c.domain, &s.domain));
                    view(&state, &user, covered_by_panel || covered_by_domain_cert, s)
                })
                .collect::<Vec<_>>(),
        ),
        Err(e) => error_response(&e),
    }
}

pub async fn get_site(
    user: AuthenticatedUser,
    path: web::Path<String>,
    state: web::Data<SitesState>,
    ssl_db: Option<web::Data<Arc<crate::ssl::SslDatabase>>>,
) -> impl Responder {
    match load_site(&state, &path) {
        Ok(site) => {
            let covered = ssl_covers_domain(&ssl_db, &site.domain);
            HttpResponse::Ok().json(view(&state, &user, covered, &site))
        }
        Err(e) => error_response(&e),
    }
}

pub async fn create_site(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    state: web::Data<SitesState>,
    jobs: web::Data<Arc<JobManager>>,
    body: web::Json<SiteCreateRequest>,
) -> impl Responder {
    if let Some(denied) = require_operator(&user, &audit, "SITE_CREATE", Some(&body.domain)) {
        return denied;
    }
    let request = match body.validate() {
        Ok(r) => r,
        Err(e) => {
            audit_failed(&audit, &user, "SITE_CREATE", &body.domain, &e.to_string());
            return error_response(&e);
        }
    };
    if !state.driver.available().await {
        audit_failed(
            &audit,
            &user,
            "SITE_CREATE",
            &request.domain,
            "runtime backend unavailable",
        );
        return error_response(&SiteError::DockerUnavailable);
    }
    let site = match register_site(&state.db, &state.proxy, &request) {
        Ok(s) => s,
        Err(e) => {
            audit_failed(
                &audit,
                &user,
                "SITE_CREATE",
                &request.domain,
                &e.to_string(),
            );
            return error_response(&e);
        }
    };
    let payload = JobTaskPayload::SiteOp {
        driver: state.driver.clone(),
        site: Box::new(site.clone()),
        target: None,
        op: SiteOp::Create,
    };
    match jobs.enqueue_job("site_create", payload).await {
        Ok(job_id) => {
            audit_ok(
                &audit,
                &user,
                "SITE_CREATE",
                &site,
                &format!(
                    "runtime={} nginx={} php={} (job {job_id})",
                    site.runtime_kind.as_str(),
                    site.nginx_version,
                    site.php_version.as_deref().unwrap_or("-")
                ),
            );
            HttpResponse::Accepted().json(json!({ "job_id": job_id, "site": site }))
        }
        Err(e) => {
            let _ = state.db.delete(&site.id);
            audit_failed(&audit, &user, "SITE_CREATE", &site.domain, &e);
            log::error!("failed to queue site creation for {}: {e}", site.domain);
            HttpResponse::InternalServerError()
                .json(json!({ "error": "Failed to queue the operation" }))
        }
    }
}

pub async fn update_runtime(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    state: web::Data<SitesState>,
    jobs: web::Data<Arc<JobManager>>,
    path: web::Path<String>,
    body: web::Json<SiteRuntimeUpdate>,
) -> impl Responder {
    let id = path.into_inner();
    if let Some(denied) = require_operator(&user, &audit, "SITE_RUNTIME_UPDATE", Some(&id)) {
        return denied;
    }
    let site = match load_site(&state, &id) {
        Ok(s) => s,
        Err(e) => return error_response(&e),
    };
    let target = match body.apply_to(&site) {
        Ok(t) => t,
        Err(e) => {
            audit_failed(
                &audit,
                &user,
                "SITE_RUNTIME_UPDATE",
                &site.domain,
                &e.to_string(),
            );
            return error_response(&e);
        }
    };
    if target == site {
        return error_response(&SiteError::InvalidRuntime(
            "the site already uses this runtime configuration".into(),
        ));
    }
    if target.aliases != site.aliases {
        if let Err(e) = ensure_aliases_available(&state.db, &state.proxy, &site.id, &target.aliases)
        {
            audit_failed(
                &audit,
                &user,
                "SITE_RUNTIME_UPDATE",
                &site.domain,
                &e.to_string(),
            );
            return error_response(&e);
        }
    }
    let before = match begin_operation(&state, &site) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let detail = format!(
        "nginx {} -> {}, php {} -> {}, mem {} -> {} MB, cpus {} -> {}, aliases [{}] -> [{}]",
        before.nginx_version,
        target.nginx_version,
        before.php_version.as_deref().unwrap_or("-"),
        target.php_version.as_deref().unwrap_or("-"),
        before.memory_limit_mb,
        target.memory_limit_mb,
        before.cpus,
        target.cpus,
        before.aliases.join(", "),
        target.aliases.join(", "),
    );
    run_operation(
        &state,
        &jobs,
        &audit,
        &user,
        "SITE_RUNTIME_UPDATE",
        "site_runtime",
        before,
        Some(target),
        SiteOp::SwitchRuntime,
        detail,
    )
    .await
}

#[derive(Deserialize)]
pub struct SiteActionPath {
    id: String,
    action: String,
}

pub async fn site_action(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    state: web::Data<SitesState>,
    jobs: web::Data<Arc<JobManager>>,
    path: web::Path<SiteActionPath>,
) -> impl Responder {
    let SiteActionPath { id, action } = path.into_inner();
    let op = match action.as_str() {
        "start" => SiteOp::Start,
        "stop" => SiteOp::Stop,
        "restart" => SiteOp::Restart,
        _ => return HttpResponse::NotFound().json(json!({ "error": "Unknown site action" })),
    };
    if let Some(denied) = require_operator(&user, &audit, "SITE_ACTION", Some(&id)) {
        return denied;
    }
    let site = match load_site(&state, &id) {
        Ok(s) => s,
        Err(e) => return error_response(&e),
    };
    let before = match begin_operation(&state, &site) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    run_operation(
        &state,
        &jobs,
        &audit,
        &user,
        "SITE_ACTION",
        "site_action",
        before,
        None,
        op,
        format!("action={action}"),
    )
    .await
}

#[derive(Deserialize)]
pub struct DeleteQuery {
    /// Also delete the document root. Defaults to keeping the files.
    #[serde(default)]
    purge: bool,
}

pub async fn delete_site(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    state: web::Data<SitesState>,
    jobs: web::Data<Arc<JobManager>>,
    path: web::Path<String>,
    query: web::Query<DeleteQuery>,
) -> impl Responder {
    let id = path.into_inner();
    if let Some(denied) = require_operator(&user, &audit, "SITE_DELETE", Some(&id)) {
        return denied;
    }
    let site = match load_site(&state, &id) {
        Ok(s) => s,
        Err(e) => return error_response(&e),
    };
    let before = match begin_operation(&state, &site) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    run_operation(
        &state,
        &jobs,
        &audit,
        &user,
        "SITE_DELETE",
        "site_delete",
        before,
        None,
        SiteOp::Delete {
            purge_files: query.purge,
        },
        format!("purge_files={}", query.purge),
    )
    .await
}

pub async fn get_config(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    state: web::Data<SitesState>,
    path: web::Path<String>,
) -> impl Responder {
    let id = path.into_inner();
    if let Some(denied) = require_operator(&user, &audit, "SITE_CONFIG_READ", Some(&id)) {
        return denied;
    }
    let site = match load_site(&state, &id) {
        Ok(s) => s,
        Err(e) => return error_response(&e),
    };
    match state.driver.read_config(&site).await {
        Ok(config) => HttpResponse::Ok().json(config),
        Err(e) => error_response(&e),
    }
}

pub async fn put_config(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    state: web::Data<SitesState>,
    path: web::Path<String>,
    body: web::Json<SiteConfig>,
) -> impl Responder {
    let id = path.into_inner();
    if let Some(denied) = require_operator(&user, &audit, "SITE_CONFIG_UPDATE", Some(&id)) {
        return denied;
    }
    let site = match load_site(&state, &id) {
        Ok(s) => s,
        Err(e) => return error_response(&e),
    };
    let config = body.into_inner().normalized();
    if let Err(e) = config.validate() {
        audit_failed(
            &audit,
            &user,
            "SITE_CONFIG_UPDATE",
            &site.domain,
            &e.to_string(),
        );
        return error_response(&e);
    }
    if !state.driver.available().await {
        return error_response(&SiteError::DockerUnavailable);
    }
    // Hold the site "busy" while files are rewritten and tested, then put the status back.
    let before = match begin_operation(&state, &site) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let log = |_: &str| {};
    let result = state.driver.apply_config(&before, &config, &log).await;
    abort_operation(&state, &before);
    match result {
        Ok(()) => {
            audit_ok(
                &audit,
                &user,
                "SITE_CONFIG_UPDATE",
                &site,
                &format!(
                    "memory_limit={} custom_nginx_bytes={}",
                    config.php.memory_limit,
                    config.custom_nginx.len()
                ),
            );
            HttpResponse::Ok().json(config)
        }
        Err(e) => {
            audit_failed(
                &audit,
                &user,
                "SITE_CONFIG_UPDATE",
                &site.domain,
                &e.to_string(),
            );
            error_response(&e)
        }
    }
}

#[derive(Deserialize)]
pub struct LogsQuery {
    /// `access`, `error` or `php-fpm`.
    #[serde(default = "default_log_kind")]
    kind: String,
    #[serde(default = "default_log_lines")]
    lines: usize,
}

fn default_log_kind() -> String {
    "error".into()
}

fn default_log_lines() -> usize {
    DEFAULT_LOG_LINES
}

pub async fn get_logs(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    state: web::Data<SitesState>,
    path: web::Path<String>,
    query: web::Query<LogsQuery>,
) -> impl Responder {
    let id = path.into_inner();
    if let Some(denied) = require_operator(&user, &audit, "SITE_LOGS_READ", Some(&id)) {
        return denied;
    }
    let Some(kind) = LogKind::parse(&query.kind) else {
        return HttpResponse::BadRequest()
            .json(json!({ "error": "kind must be one of: access, error, php-fpm" }));
    };
    let site = match load_site(&state, &id) {
        Ok(s) => s,
        Err(e) => return error_response(&e),
    };
    match state.driver.read_logs(&site, kind, query.lines).await {
        Ok(content) => HttpResponse::Ok().json(json!({ "kind": query.kind, "content": content })),
        Err(e) => error_response(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssl::SslConfig;

    #[test]
    fn ssl_config_coverage_handles_exact_and_single_label_wildcards() {
        let mut cfg = SslConfig {
            enabled: false,
            domain: Some("example.com".into()),
            ..Default::default()
        };
        assert!(!ssl_config_covers_domain(&cfg, "example.com"));

        cfg.enabled = true;
        assert!(ssl_config_covers_domain(&cfg, "Example.COM"));
        assert!(!ssl_config_covers_domain(&cfg, "blog.example.com"));

        cfg.domain = Some("*.Example.com".into());
        assert!(ssl_config_covers_domain(&cfg, "blog.example.com"));
        assert!(!ssl_config_covers_domain(&cfg, "a.b.example.com"));
        assert!(!ssl_config_covers_domain(&cfg, "example.com"));
        assert!(!ssl_config_covers_domain(&cfg, "badexample.com"));
    }
}
