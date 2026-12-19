use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use async_trait::async_trait;
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::{json, Value};
use sysinfo::{Networks, System};
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::api::sites::SitesState;
use wadm::audit::logger::AuditLogQuery;
use wadm::audit::AuditLogger;
use wadm::auth::UserRole;
use wadm::jobs::{JobDatabase, JobManager};
use wadm::middleware::Auth;
use wadm::proxy::{ProxyDatabase, ProxyRoute};
use wadm::sites::{
    LogFn, LogKind, Site, SiteConfig, SiteError, SiteRuntimeDriver, SiteStatus, SitesDatabase,
    MAX_ALIASES,
};
use wadm::ssl::{CertMetaUpdate, SslDatabase};

fn mint(username: &str, role: UserRole) -> String {
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: username.to_owned(),
        role,
        iat: usize::try_from(now).unwrap_or(0),
        exp: usize::try_from(now + 3600).unwrap_or(0),
        jti: Some(uuid::Uuid::new_v4().to_string()),
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(wadm::api::auth::JWT_SECRET.as_slice()),
    )
    .expect("encode jwt")
}

/// Stand-in runtime backend: records what jobs asked for and updates the database like the
/// real driver does.
struct MockDriver {
    db: Arc<SitesDatabase>,
    available: AtomicBool,
    ops: Mutex<Vec<String>>,
    /// Stored configuration and an optional rejection for the next `apply_config`.
    config: Mutex<Option<SiteConfig>>,
    reject_config: Mutex<Option<SiteError>>,
}

impl MockDriver {
    fn record(&self, op: String) {
        self.ops.lock().unwrap().push(op);
    }
    fn ops(&self) -> Vec<String> {
        self.ops.lock().unwrap().clone()
    }
}

#[async_trait]
impl SiteRuntimeDriver for MockDriver {
    async fn available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }
    async fn create_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError> {
        log("mock create");
        self.record(format!("create:{}", site.domain));
        self.db.set_status(&site.id, SiteStatus::Running, None)?;
        Ok(())
    }
    async fn start_site(&self, site: &Site, _log: LogFn<'_>) -> Result<(), SiteError> {
        self.record(format!("start:{}", site.id));
        self.db.set_status(&site.id, SiteStatus::Running, None)?;
        Ok(())
    }
    async fn stop_site(&self, site: &Site, _log: LogFn<'_>) -> Result<(), SiteError> {
        self.record(format!("stop:{}", site.id));
        self.db.set_status(&site.id, SiteStatus::Stopped, None)?;
        Ok(())
    }
    async fn restart_site(&self, site: &Site, _log: LogFn<'_>) -> Result<(), SiteError> {
        self.record(format!("restart:{}", site.id));
        self.db.set_status(&site.id, SiteStatus::Running, None)?;
        Ok(())
    }
    async fn switch_runtime(
        &self,
        _current: &Site,
        target: &Site,
        _log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        self.record(format!(
            "switch:{}:{}:{}",
            target.id,
            target.nginx_version,
            target.php_version.as_deref().unwrap_or("-")
        ));
        self.db.update_runtime(target)?;
        self.db.set_status(&target.id, SiteStatus::Running, None)?;
        Ok(())
    }
    async fn read_config(&self, _site: &Site) -> Result<SiteConfig, SiteError> {
        Ok(self.config.lock().unwrap().clone().unwrap_or(SiteConfig {
            php: Default::default(),
            custom_nginx: String::new(),
        }))
    }
    async fn apply_config(
        &self,
        site: &Site,
        config: &SiteConfig,
        _log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        if let Some(e) = self.reject_config.lock().unwrap().take() {
            return Err(e);
        }
        self.record(format!("config:{}:{}", site.id, config.php.memory_limit));
        *self.config.lock().unwrap() = Some(config.clone());
        Ok(())
    }
    async fn read_logs(
        &self,
        site: &Site,
        kind: LogKind,
        max_lines: usize,
    ) -> Result<String, SiteError> {
        Ok(format!("{}:{:?}:{max_lines}", site.id, kind))
    }
    async fn delete_site(
        &self,
        site: &Site,
        purge_files: bool,
        _log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        self.record(format!("delete:{}:purge={purge_files}", site.id));
        self.db.delete(&site.id)?;
        Ok(())
    }
}

struct Harness {
    _dir: TempDir,
    audit: Arc<AuditLogger>,
    jobs: Arc<JobManager>,
    state: web::Data<SitesState>,
    db: Arc<SitesDatabase>,
    proxy: Arc<ProxyDatabase>,
    driver: Arc<MockDriver>,
}

fn harness() -> Harness {
    let dir = TempDir::new().unwrap();
    let db = Arc::new(SitesDatabase::new(dir.path().join("wadm.db")).unwrap());
    let proxy = Arc::new(ProxyDatabase::new(dir.path().join("wadm.db")).unwrap());
    let driver = Arc::new(MockDriver {
        db: db.clone(),
        available: AtomicBool::new(true),
        ops: Mutex::new(Vec::new()),
        config: Mutex::new(None),
        reject_config: Mutex::new(None),
    });
    let state = web::Data::new(
        SitesState::new(db.clone(), proxy.clone(), driver.clone())
            .with_sites_root(dir.path().join("sites")),
    );
    let audit = Arc::new(AuditLogger::new(dir.path().join("audit.db")).unwrap());
    let job_db = Arc::new(JobDatabase::new(dir.path().join("jobs.db")).unwrap());
    let jobs = JobManager::new(job_db);
    Harness {
        _dir: dir,
        audit,
        jobs,
        state,
        db,
        proxy,
        driver,
    }
}

macro_rules! app {
    ($h:expr) => {{
        let (tx, _) = tokio::sync::broadcast::channel::<wadm::api::monitor::SystemStats>(4);
        test::init_service(
            App::new()
                .app_data(web::Data::new(wadm::api::monitor::AppState {
                    sys: Mutex::new(System::new()),
                    networks: Mutex::new(Networks::new()),
                    metrics_sender: tx,
                }))
                .app_data($h.state.clone())
                .app_data(web::Data::new($h.audit.clone()))
                .app_data(web::Data::new($h.jobs.clone()))
                .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
        )
        .await
    }};
}

fn req(
    method: &str,
    uri: &str,
    role: Option<UserRole>,
    body: Option<Value>,
) -> actix_http::Request {
    let mut r = match method {
        "GET" => TestRequest::get(),
        "PUT" => TestRequest::put(),
        "PATCH" => TestRequest::patch(),
        "DELETE" => TestRequest::delete(),
        _ => TestRequest::post(),
    }
    .uri(uri);
    if let Some(role) = role {
        r = r.insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", mint("tester", role)),
        ));
    }
    if let Some(b) = body {
        r = r.set_json(b);
    }
    r.to_request()
}

async fn wait_job(h: &Harness, job_id: &str) -> String {
    for _ in 0..100 {
        if let Ok(Some(job)) = h.jobs.get_job(job_id) {
            if job.status == "completed" || job.status == "failed" {
                return job.status;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("job {job_id} did not finish");
}

async fn create(
    h: &Harness,
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    body: Value,
) -> Value {
    let resp = test::call_service(
        app,
        req("POST", "/api/sites", Some(UserRole::Operator), Some(body)),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let out: Value = test::read_body_json(resp).await;
    assert_eq!(
        wait_job(h, out["job_id"].as_str().unwrap()).await,
        "completed"
    );
    out
}

fn php_site(domain: &str) -> Value {
    json!({ "domain": domain, "runtime_kind": "php_nginx", "nginx_version": "1.26", "php_version": "8.3" })
}

#[actix_web::test]
async fn unauthenticated_requests_get_401_everywhere() {
    let h = harness();
    let app = app!(h);
    for (m, uri) in [
        ("GET", "/api/sites"),
        ("GET", "/api/sites/runtimes"),
        ("POST", "/api/sites"),
        ("GET", "/api/sites/abcdef012345"),
        ("DELETE", "/api/sites/abcdef012345"),
        ("PATCH", "/api/sites/abcdef012345/runtime"),
        ("POST", "/api/sites/abcdef012345/start"),
        ("GET", "/api/sites/abcdef012345/config"),
        ("PUT", "/api/sites/abcdef012345/config"),
        ("GET", "/api/sites/abcdef012345/logs"),
    ] {
        let resp = test::call_service(&app, req(m, uri, None, Some(json!({})))).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{m} {uri}");
    }
}

#[actix_web::test]
async fn viewer_can_read_but_every_mutation_is_forbidden_and_audited() {
    let h = harness();
    let app = app!(h);
    let site = create(&h, &app, php_site("blog.example.com")).await;
    let id = site["site"]["id"].as_str().unwrap().to_string();

    for uri in [
        "/api/sites",
        "/api/sites/runtimes",
        &format!("/api/sites/{id}"),
    ] {
        let resp = test::call_service(&app, req("GET", uri, Some(UserRole::Viewer), None)).await;
        assert_eq!(resp.status(), StatusCode::OK, "viewer GET {uri}");
    }
    let before = h.driver.ops().len();
    for (m, uri, body) in [
        (
            "POST",
            "/api/sites".to_string(),
            Some(php_site("x.example.com")),
        ),
        (
            "PATCH",
            format!("/api/sites/{id}/runtime"),
            Some(json!({ "php_version": "8.4" })),
        ),
        ("POST", format!("/api/sites/{id}/stop"), None),
        ("DELETE", format!("/api/sites/{id}"), None),
    ] {
        let resp = test::call_service(&app, req(m, &uri, Some(UserRole::Viewer), body)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "viewer {m} {uri}");
    }
    assert_eq!(
        h.driver.ops().len(),
        before,
        "denied calls must not reach the driver"
    );
    assert_eq!(h.db.list().unwrap().len(), 1);

    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    for action in [
        "SITE_CREATE",
        "SITE_RUNTIME_UPDATE",
        "SITE_ACTION",
        "SITE_DELETE",
    ] {
        assert!(
            logs.iter()
                .any(|l| l.action == action && l.status == "DENIED"),
            "{action} denial must be audited"
        );
    }
}

#[actix_web::test]
async fn operator_creates_a_site_through_a_job_and_it_is_audited() {
    let h = harness();
    let app = app!(h);
    let out = create(&h, &app, php_site("Blog.Example.com")).await;
    assert_eq!(
        out["site"]["domain"], "blog.example.com",
        "domain is normalized"
    );
    assert_eq!(out["site"]["status"], "creating");
    assert!(h
        .driver
        .ops()
        .contains(&"create:blog.example.com".to_string()));

    let id = out["site"]["id"].as_str().unwrap();
    let resp = test::call_service(
        &app,
        req(
            "GET",
            &format!("/api/sites/{id}"),
            Some(UserRole::Viewer),
            None,
        ),
    )
    .await;
    let got: Value = test::read_body_json(resp).await;
    assert_eq!(got["status"], "running");
    assert_eq!(got["php_version"], "8.3");

    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    assert!(logs.iter().any(|l| l.action == "SITE_CREATE"
        && l.status == "SUCCESS"
        && l.resource.as_deref() == Some("blog.example.com")));
}

#[actix_web::test]
async fn invalid_requests_are_rejected_before_anything_is_stored() {
    let h = harness();
    let app = app!(h);
    let bad = [
        json!({ "domain": "not a domain", "runtime_kind": "static" }),
        json!({ "domain": "localhost", "runtime_kind": "static" }),
        json!({ "domain": "a.example.com", "runtime_kind": "php_nginx", "php_version": "5.6" }),
        json!({ "domain": "a.example.com", "runtime_kind": "php_nginx", "php_version": "8.3; rm -rf /" }),
        json!({ "domain": "a.example.com", "runtime_kind": "static", "nginx_version": "latest" }),
        json!({ "domain": "a.example.com", "runtime_kind": "static", "php_version": "8.3" }),
        json!({ "domain": "a.example.com", "runtime_kind": "static", "memory_limit_mb": 1 }),
        json!({ "domain": "a.example.com", "runtime_kind": "static", "cpus": 99 }),
        json!({ "domain": "a.example.com", "runtime_kind": "nope" }),
        json!({ "domain": "a.example.com", "runtime_kind": "static", "image": "evil:latest" }),
    ];
    for body in bad {
        let resp = test::call_service(
            &app,
            req(
                "POST",
                "/api/sites",
                Some(UserRole::Admin),
                Some(body.clone()),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    assert!(h.db.list().unwrap().is_empty());
    assert!(h.driver.ops().is_empty());
}

#[actix_web::test]
async fn duplicate_domain_is_a_409_and_docker_outage_a_503() {
    let h = harness();
    let app = app!(h);
    create(&h, &app, php_site("dup.example.com")).await;
    let resp = test::call_service(
        &app,
        req(
            "POST",
            "/api/sites",
            Some(UserRole::Operator),
            Some(php_site("DUP.example.com")),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(h.db.list().unwrap().len(), 1);

    h.driver.available.store(false, Ordering::SeqCst);
    let resp = test::call_service(
        &app,
        req(
            "POST",
            "/api/sites",
            Some(UserRole::Operator),
            Some(php_site("new.example.com")),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        h.db.list().unwrap().len(),
        1,
        "nothing stored when the backend is down"
    );

    let resp = test::call_service(
        &app,
        req("GET", "/api/sites/runtimes", Some(UserRole::Viewer), None),
    )
    .await;
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["docker_available"], false);
    assert!(body["php"].as_array().unwrap().contains(&json!("8.4")));
    assert!(body["nginx"].as_array().unwrap().contains(&json!("1.27")));
}

#[actix_web::test]
async fn runtime_switch_changes_php_and_nginx_independently() {
    let h = harness();
    let app = app!(h);
    let out = create(&h, &app, php_site("rt.example.com")).await;
    let id = out["site"]["id"].as_str().unwrap().to_string();
    let uri = format!("/api/sites/{id}/runtime");

    let resp = test::call_service(
        &app,
        req(
            "PATCH",
            &uri,
            Some(UserRole::Operator),
            Some(json!({ "php_version": "8.4" })),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let out: Value = test::read_body_json(resp).await;
    assert_eq!(
        wait_job(&h, out["job_id"].as_str().unwrap()).await,
        "completed"
    );
    let s = h.db.get(&id).unwrap().unwrap();
    assert_eq!(
        (s.nginx_version.as_str(), s.php_version.as_deref()),
        ("1.26", Some("8.4"))
    );

    let resp = test::call_service(
        &app,
        req(
            "PATCH",
            &uri,
            Some(UserRole::Admin),
            Some(json!({ "nginx_version": "1.24" })),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let out: Value = test::read_body_json(resp).await;
    assert_eq!(
        wait_job(&h, out["job_id"].as_str().unwrap()).await,
        "completed"
    );
    let s = h.db.get(&id).unwrap().unwrap();
    assert_eq!(
        (s.nginx_version.as_str(), s.php_version.as_deref()),
        ("1.24", Some("8.4"))
    );

    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    assert!(logs.iter().any(|l| l.action == "SITE_RUNTIME_UPDATE"
        && l.status == "SUCCESS"
        && l.details
            .as_deref()
            .unwrap_or_default()
            .contains("php 8.3 -> 8.4")));
}

#[actix_web::test]
async fn runtime_switch_rejects_invalid_versions_noops_and_unknown_sites() {
    let h = harness();
    let app = app!(h);
    let out = create(&h, &app, php_site("rt.example.com")).await;
    let id = out["site"]["id"].as_str().unwrap().to_string();
    let uri = format!("/api/sites/{id}/runtime");
    let ops_before = h.driver.ops().len();

    for body in [
        json!({ "php_version": "7.4" }),
        json!({ "nginx_version": "9.9" }),
        json!({ "php_version": "8.3" }), // already the current runtime
        json!({}),                       // nothing requested
        json!({ "memory_limit_mb": 10 }),
        json!({ "bogus": 1 }),
    ] {
        let resp = test::call_service(
            &app,
            req("PATCH", &uri, Some(UserRole::Operator), Some(body.clone())),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    assert_eq!(h.driver.ops().len(), ops_before);
    assert_eq!(h.db.get(&id).unwrap().unwrap().status, SiteStatus::Running);

    for bad_id in ["abcdef012345", "../../etc/passwd", "nope"] {
        let resp = test::call_service(
            &app,
            req(
                "PATCH",
                &format!("/api/sites/{bad_id}/runtime"),
                Some(UserRole::Operator),
                Some(json!({ "php_version": "8.4" })),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{bad_id}");
    }
}

#[actix_web::test]
async fn busy_sites_reject_overlapping_operations() {
    let h = harness();
    let app = app!(h);
    let out = create(&h, &app, php_site("busy.example.com")).await;
    let id = out["site"]["id"].as_str().unwrap().to_string();
    h.db.set_status(&id, SiteStatus::Updating, None).unwrap();
    let ops_before = h.driver.ops().len();

    for (m, uri, body) in [
        (
            "PATCH",
            format!("/api/sites/{id}/runtime"),
            Some(json!({ "php_version": "8.4" })),
        ),
        ("POST", format!("/api/sites/{id}/restart"), None),
        ("DELETE", format!("/api/sites/{id}"), None),
    ] {
        let resp = test::call_service(&app, req(m, &uri, Some(UserRole::Operator), body)).await;
        assert_eq!(resp.status(), StatusCode::CONFLICT, "{m} {uri}");
    }
    assert_eq!(h.driver.ops().len(), ops_before);
}

#[actix_web::test]
async fn lifecycle_actions_and_delete_run_as_jobs() {
    let h = harness();
    let app = app!(h);
    let out = create(&h, &app, php_site("life.example.com")).await;
    let id = out["site"]["id"].as_str().unwrap().to_string();

    for (action, expected) in [
        ("stop", "stopped"),
        ("start", "running"),
        ("restart", "running"),
    ] {
        let resp = test::call_service(
            &app,
            req(
                "POST",
                &format!("/api/sites/{id}/{action}"),
                Some(UserRole::Operator),
                None,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::ACCEPTED, "{action}");
        let out: Value = test::read_body_json(resp).await;
        assert_eq!(
            wait_job(&h, out["job_id"].as_str().unwrap()).await,
            "completed"
        );
        assert_eq!(
            h.db.get(&id).unwrap().unwrap().status.as_str(),
            expected,
            "{action}"
        );
    }

    let resp = test::call_service(
        &app,
        req(
            "POST",
            &format!("/api/sites/{id}/explode"),
            Some(UserRole::Admin),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = test::call_service(
        &app,
        req(
            "DELETE",
            &format!("/api/sites/{id}?purge=true"),
            Some(UserRole::Operator),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let out: Value = test::read_body_json(resp).await;
    assert_eq!(
        wait_job(&h, out["job_id"].as_str().unwrap()).await,
        "completed"
    );
    assert!(h.driver.ops().contains(&format!("delete:{id}:purge=true")));
    assert!(h.db.get(&id).unwrap().is_none());

    let resp = test::call_service(
        &app,
        req(
            "GET",
            &format!("/api/sites/{id}"),
            Some(UserRole::Viewer),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn delete_keeps_files_unless_purge_is_requested() {
    let h = harness();
    let app = app!(h);
    let out = create(&h, &app, php_site("keep.example.com")).await;
    let id = out["site"]["id"].as_str().unwrap().to_string();
    let resp = test::call_service(
        &app,
        req(
            "DELETE",
            &format!("/api/sites/{id}"),
            Some(UserRole::Admin),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let out: Value = test::read_body_json(resp).await;
    wait_job(&h, out["job_id"].as_str().unwrap()).await;
    assert!(h.driver.ops().contains(&format!("delete:{id}:purge=false")));
}

#[actix_web::test]
async fn interrupted_operations_are_flagged_on_startup() {
    let h = harness();
    let app = app!(h);
    let out = create(&h, &app, php_site("crash.example.com")).await;
    let id = out["site"]["id"].as_str().unwrap().to_string();
    h.db.set_status(&id, SiteStatus::Updating, None).unwrap();
    assert_eq!(h.state.recover_interrupted(), 1);
    let s = h.db.get(&id).unwrap().unwrap();
    assert_eq!(s.status, SiteStatus::Error);
    assert!(s.last_error.unwrap().contains("restart"));
    assert_eq!(h.state.recover_interrupted(), 0);
}

async fn site_id(
    h: &Harness,
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
) -> String {
    let out = create(h, app, php_site("conf.example.com")).await;
    out["site"]["id"].as_str().unwrap().to_string()
}

fn config_body(memory: &str, custom: &str) -> Value {
    json!({
        "php": {
            "memory_limit": memory,
            "upload_max_filesize": "64M",
            "post_max_size": "64M",
            "max_execution_time": 60,
            "display_errors": false
        },
        "custom_nginx": custom
    })
}

#[actix_web::test]
async fn config_and_logs_are_operator_only_and_denials_are_audited() {
    let h = harness();
    let app = app!(h);
    let id = site_id(&h, &app).await;
    let before = h.driver.ops().len();
    for (m, uri, body) in [
        ("GET", format!("/api/sites/{id}/config"), None),
        (
            "PUT",
            format!("/api/sites/{id}/config"),
            Some(config_body("512M", "")),
        ),
        ("GET", format!("/api/sites/{id}/logs?kind=access"), None),
    ] {
        let resp = test::call_service(&app, req(m, &uri, Some(UserRole::Viewer), body)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "viewer {m} {uri}");
    }
    assert_eq!(h.driver.ops().len(), before);
    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    for action in ["SITE_CONFIG_READ", "SITE_CONFIG_UPDATE", "SITE_LOGS_READ"] {
        assert!(
            logs.iter()
                .any(|l| l.action == action && l.status == "DENIED"),
            "{action} denial must be audited"
        );
    }
}

#[actix_web::test]
async fn operator_reads_and_updates_the_site_config() {
    let h = harness();
    let app = app!(h);
    let id = site_id(&h, &app).await;
    let uri = format!("/api/sites/{id}/config");

    let resp = test::call_service(&app, req("GET", &uri, Some(UserRole::Operator), None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let got: Value = test::read_body_json(resp).await;
    assert_eq!(got["php"]["memory_limit"], "256M");

    let resp = test::call_service(
        &app,
        req(
            "PUT",
            &uri,
            Some(UserRole::Operator),
            Some(config_body("512m", "location /a { return 204; }")),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let saved: Value = test::read_body_json(resp).await;
    assert_eq!(
        saved["php"]["memory_limit"], "512M",
        "values are normalized"
    );
    assert!(h.driver.ops().contains(&format!("config:{id}:512M")));
    assert_eq!(
        h.db.get(&id).unwrap().unwrap().status,
        SiteStatus::Running,
        "status is restored after the update"
    );

    let resp = test::call_service(&app, req("GET", &uri, Some(UserRole::Admin), None)).await;
    let got: Value = test::read_body_json(resp).await;
    assert_eq!(got["custom_nginx"], "location /a { return 204; }");

    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    assert!(logs
        .iter()
        .any(|l| l.action == "SITE_CONFIG_UPDATE" && l.status == "SUCCESS"));
}

#[actix_web::test]
async fn invalid_config_is_rejected_without_reaching_the_driver() {
    let h = harness();
    let app = app!(h);
    let id = site_id(&h, &app).await;
    let uri = format!("/api/sites/{id}/config");
    let before = h.driver.ops().len();
    for body in [
        config_body("lots", ""),
        config_body("256M", "include /etc/shadow;"),
        config_body("256M", "}\nserver {"),
        json!({ "php": config_body("256M", "")["php"], "custom_nginx": "", "extra": 1 }),
    ] {
        let resp =
            test::call_service(&app, req("PUT", &uri, Some(UserRole::Operator), Some(body))).await;
        assert!(
            resp.status() == StatusCode::BAD_REQUEST,
            "unexpected {}",
            resp.status()
        );
    }
    assert_eq!(h.driver.ops().len(), before);
    assert!(h.db.get(&id).unwrap().unwrap().status == SiteStatus::Running);
}

#[actix_web::test]
async fn driver_rejection_returns_line_diagnostics_and_restores_the_status() {
    let h = harness();
    let app = app!(h);
    let id = site_id(&h, &app).await;
    *h.driver.reject_config.lock().unwrap() = Some(SiteError::InvalidConfig {
        message: "unknown directive \"bogus\"".into(),
        line: Some(3),
    });
    let resp = test::call_service(
        &app,
        req(
            "PUT",
            &format!("/api/sites/{id}/config"),
            Some(UserRole::Operator),
            Some(config_body("256M", "a;\nb;\nbogus on;")),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["line"], 3);
    assert!(body["detail"].as_str().unwrap().contains("bogus"));
    assert_eq!(h.db.get(&id).unwrap().unwrap().status, SiteStatus::Running);
    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    assert!(logs
        .iter()
        .any(|l| l.action == "SITE_CONFIG_UPDATE" && l.status == "FAILED"));
}

#[actix_web::test]
async fn config_update_conflicts_with_a_busy_site_and_needs_docker() {
    let h = harness();
    let app = app!(h);
    let id = site_id(&h, &app).await;
    let uri = format!("/api/sites/{id}/config");
    h.db.set_status(&id, SiteStatus::Updating, None).unwrap();
    let resp = test::call_service(
        &app,
        req(
            "PUT",
            &uri,
            Some(UserRole::Operator),
            Some(config_body("512M", "")),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    h.db.set_status(&id, SiteStatus::Running, None).unwrap();
    h.driver.available.store(false, Ordering::SeqCst);
    let resp = test::call_service(
        &app,
        req(
            "PUT",
            &uri,
            Some(UserRole::Operator),
            Some(config_body("512M", "")),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[actix_web::test]
async fn logs_endpoint_validates_kind_and_site() {
    let h = harness();
    let app = app!(h);
    let id = site_id(&h, &app).await;

    let resp = test::call_service(
        &app,
        req(
            "GET",
            &format!("/api/sites/{id}/logs?kind=php-fpm&lines=50"),
            Some(UserRole::Operator),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["kind"], "php-fpm");
    assert_eq!(body["content"], format!("{id}:PhpFpm:50"));

    let resp = test::call_service(
        &app,
        req(
            "GET",
            &format!("/api/sites/{id}/logs"),
            Some(UserRole::Operator),
            None,
        ),
    )
    .await;
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["kind"], "error", "defaults to the error log");

    for kind in ["../../etc/passwd", "syslog", ""] {
        let resp = test::call_service(
            &app,
            req(
                "GET",
                &format!("/api/sites/{id}/logs?kind={kind}"),
                Some(UserRole::Operator),
                None,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "kind {kind:?}");
    }
    let resp = test::call_service(
        &app,
        req(
            "GET",
            "/api/sites/abcdef012345/logs",
            Some(UserRole::Operator),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn docroot_is_only_revealed_to_operators() {
    let h = harness();
    let app = app!(h);
    let id = site_id(&h, &app).await;
    for (role, expected) in [
        (UserRole::Viewer, false),
        (UserRole::Operator, true),
        (UserRole::Admin, true),
    ] {
        for uri in ["/api/sites".to_string(), format!("/api/sites/{id}")] {
            let resp = test::call_service(&app, req("GET", &uri, Some(role), None)).await;
            let body: Value = test::read_body_json(resp).await;
            let site = if body.is_array() { &body[0] } else { &body };
            assert_eq!(site["domain"], "conf.example.com");
            match site.get("docroot").and_then(Value::as_str) {
                Some(path) => {
                    assert!(expected, "{role:?} must not see the docroot");
                    assert!(
                        path.ends_with(&format!("{id}/public"))
                            || path.ends_with(&format!("{id}\\public")),
                        "{path}"
                    );
                }
                None => assert!(!expected, "{role:?} should see the docroot"),
            }
        }
    }
}

#[actix_web::test]
async fn aliases_are_validated_created_and_updated() {
    let h = harness();
    let app = app!(h);

    let out = create(
        &h,
        &app,
        json!({
            "domain": "shop.example.com",
            "aliases": ["WWW.Shop.Example.com.", "store.example.com", "www.shop.example.com"],
            "runtime_kind": "static",
            "nginx_version": "1.26"
        }),
    )
    .await;
    let id = out["site"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        out["site"]["aliases"],
        json!(["www.shop.example.com", "store.example.com"])
    );

    let resp = test::call_service(
        &app,
        req(
            "GET",
            &format!("/api/sites/{id}"),
            Some(UserRole::Viewer),
            None,
        ),
    )
    .await;
    let got: Value = test::read_body_json(resp).await;
    assert_eq!(
        got["aliases"],
        json!(["www.shop.example.com", "store.example.com"])
    );

    // Invalid alias inputs on create
    let too_many: Vec<String> = (0..=MAX_ALIASES)
        .map(|i| format!("a{i}.example.com"))
        .collect();
    for bad in [
        json!({ "domain": "x.example.com", "aliases": ["X.Example.com"], "runtime_kind": "static" }),
        json!({ "domain": "x.example.com", "aliases": ["not a domain"], "runtime_kind": "static" }),
        json!({ "domain": "x.example.com", "aliases": too_many, "runtime_kind": "static" }),
    ] {
        let resp = test::call_service(
            &app,
            req("POST", "/api/sites", Some(UserRole::Operator), Some(bad)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // Update aliases via PATCH /runtime
    let resp = test::call_service(
        &app,
        req(
            "PATCH",
            &format!("/api/sites/{id}/runtime"),
            Some(UserRole::Operator),
            Some(json!({ "aliases": ["Outlet.Example.com"] })),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let out: Value = test::read_body_json(resp).await;
    assert_eq!(
        wait_job(&h, out["job_id"].as_str().unwrap()).await,
        "completed"
    );
    assert_eq!(
        h.db.get(&id).unwrap().unwrap().aliases,
        vec!["outlet.example.com"]
    );
}

#[actix_web::test]
async fn duplicate_alias_collisions_return_409_on_create_and_update() {
    let h = harness();
    let app = app!(h);

    create(
        &h,
        &app,
        json!({
            "domain": "primary.example.com",
            "aliases": ["alias.example.com"],
            "runtime_kind": "static"
        }),
    )
    .await;

    // Create colliding on primary -> existing alias, and alias -> existing primary/alias
    for body in [
        json!({ "domain": "alias.example.com", "runtime_kind": "static" }),
        json!({ "domain": "other.example.com", "aliases": ["primary.example.com"], "runtime_kind": "static" }),
        json!({ "domain": "other.example.com", "aliases": ["alias.example.com"], "runtime_kind": "static" }),
    ] {
        let resp = test::call_service(
            &app,
            req("POST", "/api/sites", Some(UserRole::Operator), Some(body)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    let other = create(
        &h,
        &app,
        json!({ "domain": "other.example.com", "runtime_kind": "static" }),
    )
    .await;
    let other_id = other["site"]["id"].as_str().unwrap().to_string();

    // Also add an app proxy route collision
    h.proxy
        .create_or_update_route(&ProxyRoute {
            id: "r-app".into(),
            app_id: "nextcloud".into(),
            domain: Some("cloud.example.com".into()),
            path_prefix: None,
            target_url: "http://127.0.0.1:18080".into(),
            websocket_support: true,
            created_at: "t".into(),
        })
        .unwrap();

    for alias in [
        "primary.example.com",
        "alias.example.com",
        "cloud.example.com",
    ] {
        let resp = test::call_service(
            &app,
            req(
                "PATCH",
                &format!("/api/sites/{other_id}/runtime"),
                Some(UserRole::Operator),
                Some(json!({ "aliases": [alias] })),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT, "alias {alias}");
    }
}

#[actix_web::test]
async fn effective_ssl_enabled_reflects_ssl_db_coverage() {
    let h = harness();
    let ssl_db = Arc::new(SslDatabase::new(h._dir.path().join("ssl.db")).unwrap());
    let (tx, _) = tokio::sync::broadcast::channel::<wadm::api::monitor::SystemStats>(4);
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(wadm::api::monitor::AppState {
                sys: Mutex::new(System::new()),
                networks: Mutex::new(Networks::new()),
                metrics_sender: tx,
            }))
            .app_data(h.state.clone())
            .app_data(web::Data::new(h.audit.clone()))
            .app_data(web::Data::new(h.jobs.clone()))
            .app_data(web::Data::new(ssl_db.clone()))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let covered_site = create(&h, &app, php_site("blog.example.com")).await;
    let covered_id = covered_site["site"]["id"].as_str().unwrap().to_string();
    let deep_site = create(&h, &app, php_site("a.b.example.com")).await;
    let deep_id = deep_site["site"]["id"].as_str().unwrap().to_string();
    let local_ssl_site = create(&h, &app, php_site("own.other.net")).await;
    let local_ssl_id = local_ssl_site["site"]["id"].as_str().unwrap().to_string();
    h.db.set_ssl_enabled(&local_ssl_id, true).unwrap();

    // SSL disabled -> only site.ssl_enabled=true reports true
    let resp = test::call_service(
        &app,
        req(
            "GET",
            &format!("/api/sites/{covered_id}"),
            Some(UserRole::Viewer),
            None,
        ),
    )
    .await;
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["ssl_enabled"], false);

    // Enable wildcard cert for *.example.com
    ssl_db
        .update_certificate(&CertMetaUpdate {
            mode: "lets_encrypt",
            domain: Some("*.example.com"),
            email: None,
            cert_path: "/tmp/c.pem",
            key_path: "/tmp/k.pem",
            issuer: "LE",
            expires_at: None,
        })
        .unwrap();
    ssl_db.set_enabled(true, false).unwrap();

    let resp = test::call_service(
        &app,
        req(
            "GET",
            &format!("/api/sites/{covered_id}"),
            Some(UserRole::Viewer),
            None,
        ),
    )
    .await;
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["ssl_enabled"], true);

    let resp = test::call_service(
        &app,
        req(
            "GET",
            &format!("/api/sites/{deep_id}"),
            Some(UserRole::Viewer),
            None,
        ),
    )
    .await;
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(
        body["ssl_enabled"], false,
        "wildcard only covers single label"
    );

    let resp =
        test::call_service(&app, req("GET", "/api/sites", Some(UserRole::Viewer), None)).await;
    let list: Vec<Value> = test::read_body_json(resp).await;
    let by_domain = |d: &str| list.iter().find(|s| s["domain"] == d).unwrap().clone();
    assert_eq!(by_domain("blog.example.com")["ssl_enabled"], true);
    assert_eq!(by_domain("a.b.example.com")["ssl_enabled"], false);
    assert_eq!(by_domain("own.other.net")["ssl_enabled"], true);
}
