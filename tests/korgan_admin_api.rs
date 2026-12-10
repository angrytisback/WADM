//! Integration tests for F12: `/api/korgan/*` WADM admin extensions, RBAC enforcement,
//! superadmin bootstrap, SHA-256 audit chain verification/tamper detection, paginated
//! audit logs, and user account unlock.

use std::sync::{Arc, Mutex, Once, OnceLock};

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::{json, Value};
use sysinfo::{Networks, System};
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::api::monitor::AppState;
use wadm::auth::{UserDatabase, UserRole};
use wadm::korgan::{build_cors_from_env, KorganBridge, KorganRuntime};
use wadm::middleware::Auth;

static INIT_ENV: Once = Once::new();
static TEST_DATA_DIR: OnceLock<TempDir> = OnceLock::new();

fn ensure_test_env() {
    INIT_ENV.call_once(|| {
        let dir = TempDir::new().expect("create shared test data dir");
        std::env::set_var("WADM_DATA_DIR", dir.path());
        let _ = TEST_DATA_DIR.set(dir);
        let _ = ::korgan::telemetry::init_prometheus();
    });
}

fn mint_wadm_token(username: &str, role: UserRole) -> String {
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
    .expect("encode wadm jwt")
}

struct AdminApiHarness {
    tempdir: TempDir,
    runtime: KorganRuntime,
    bridge: KorganBridge,
    user_db: Arc<UserDatabase>,
    app_state: web::Data<AppState>,
    job_manager: Arc<wadm::api::jobs::JobManager>,
    proxy_db: Arc<wadm::proxy::ProxyDatabase>,
    cluster_db: Arc<wadm::cluster::ClusterDatabase>,
    ssl_db: Arc<wadm::ssl::SslDatabase>,
    audit_logger: Arc<wadm::audit::AuditLogger>,
    challenge_store: wadm::ssl::AcmeChallengeStore,
    admin_token: String,
    operator_token: String,
    viewer_token: String,
}

impl AdminApiHarness {
    async fn start() -> Self {
        ensure_test_env();
        let tempdir = TempDir::new().expect("create tempdir");
        let runtime = KorganRuntime::start_with_data_dir(tempdir.path().to_path_buf())
            .await
            .expect("start KorganRuntime");
        let bridge = KorganBridge::new(&runtime.state())
            .expect("build KorganBridge")
            .with_registration_open(true);

        let wadm_db = tempdir.path().join("wadm_test.db");
        let user_db = Arc::new(UserDatabase::new(wadm_db.clone()).expect("user db"));
        user_db
            .create_user("admin", "AdminPass123!", UserRole::Admin)
            .expect("seed admin");
        user_db
            .create_user("operator", "OperatorPass123!", UserRole::Operator)
            .expect("seed operator");
        user_db
            .create_user("viewer", "ViewerPass123!", UserRole::Viewer)
            .expect("seed viewer");

        let admin_token = mint_wadm_token("admin", UserRole::Admin);
        let operator_token = mint_wadm_token("operator", UserRole::Operator);
        let viewer_token = mint_wadm_token("viewer", UserRole::Viewer);

        let job_db = Arc::new(wadm::api::jobs::JobDatabase::new(wadm_db.clone()).expect("job db"));
        let ssl_db = Arc::new(wadm::ssl::SslDatabase::new(wadm_db.clone()).expect("ssl db"));
        let proxy_db =
            Arc::new(wadm::proxy::ProxyDatabase::new(wadm_db.clone()).expect("proxy db"));
        let cluster_db =
            Arc::new(wadm::cluster::ClusterDatabase::new(wadm_db.clone()).expect("cluster db"));
        let audit_logger = Arc::new(wadm::audit::AuditLogger::new(wadm_db).expect("audit logger"));
        let challenge_store = wadm::ssl::create_challenge_store();
        let job_manager = wadm::api::jobs::JobManager::new_with_ssl(
            job_db,
            challenge_store.clone(),
            ssl_db.clone(),
        );

        let sys = System::new_all();
        let networks = Networks::new_with_refreshed_list();
        let (metrics_sender, _) =
            tokio::sync::broadcast::channel::<wadm::api::monitor::SystemStats>(32);
        let app_state = web::Data::new(AppState {
            sys: Mutex::new(sys),
            networks: Mutex::new(networks),
            metrics_sender,
        });

        Self {
            tempdir,
            runtime,
            bridge,
            user_db,
            app_state,
            job_manager,
            proxy_db,
            cluster_db,
            ssl_db,
            audit_logger,
            challenge_store,
            admin_token,
            operator_token,
            viewer_token,
        }
    }

    async fn shutdown(self) {
        self.runtime.shutdown().await;
    }
}

macro_rules! init_test_app {
    ($harness:expr) => {{
        let auth_store = web::Data::new(Mutex::new(None::<wadm::api::auth::AuthStore>));
        let app_config = web::Data::new(Mutex::new(wadm::api::config::AppConfig::default()));
        let driver_registry = web::Data::new(wadm::drivers::DriverRegistry::detect_and_init());
        let plugin_manager =
            web::Data::new(Arc::new(wadm::plugins::PluginManager::default_instance()));
        let plugin_store = web::Data::new(Arc::new(wadm::plugins::PluginStore::new()));
        let cluster_manager = web::Data::new(Arc::new(wadm::cluster::ClusterManager::new(
            $harness.cluster_db.clone(),
        )));
        let cors_origins = $harness
            .runtime
            .state()
            .settings()
            .server
            .cors_allowed_origins
            .clone();

        test::init_service(
            App::new()
                .app_data($harness.app_state.clone())
                .app_data(auth_store)
                .app_data(app_config)
                .app_data(web::Data::new($harness.job_manager.clone()))
                .app_data(driver_registry)
                .app_data(plugin_manager)
                .app_data(plugin_store)
                .app_data(web::Data::new($harness.user_db.clone()))
                .app_data(web::Data::new($harness.audit_logger.clone()))
                .app_data(web::Data::new($harness.cluster_db.clone()))
                .app_data(cluster_manager)
                .app_data(web::Data::new($harness.ssl_db.clone()))
                .app_data(web::Data::new($harness.challenge_store.clone()))
                .app_data(web::Data::new($harness.proxy_db.clone()))
                .app_data(web::Data::new($harness.runtime.state()))
                .app_data(web::Data::new($harness.runtime.context()))
                .app_data(web::Data::new($harness.bridge.clone()))
                .wrap(build_cors_from_env(None, None, Some(&cors_origins)))
                .configure(wadm::korgan::bridge::configure_routes)
                .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
        )
        .await
    }};
}

#[actix_web::test]
async fn admin_api_enforces_auth_and_admin_rbac() {
    let harness = AdminApiHarness::start().await;
    let app = init_test_app!(harness);

    let sample_id = uuid::Uuid::new_v4();
    let endpoints = [
        ("GET", "/api/korgan/status"),
        ("POST", "/api/korgan/bootstrap"),
        ("POST", "/api/korgan/audit/verify"),
        ("GET", "/api/korgan/audit-logs"),
    ];

    for (method, path) in endpoints {
        let req = match method {
            "GET" => TestRequest::get().uri(path).to_request(),
            _ => TestRequest::post()
                .uri(path)
                .set_json(json!({ "email": "a@example.com", "password": "StrongPassword123!" }))
                .to_request(),
        };
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    let unauth_unlock = test::call_service(
        &app,
        TestRequest::post()
            .uri(&format!("/api/korgan/users/{sample_id}/unlock"))
            .to_request(),
    )
    .await;
    assert_eq!(unauth_unlock.status(), StatusCode::UNAUTHORIZED);

    for token in [&harness.viewer_token, &harness.operator_token] {
        let resp = test::call_service(
            &app,
            TestRequest::get()
                .uri("/api/korgan/status")
                .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    harness.shutdown().await;
}

#[actix_web::test]
async fn admin_api_status_and_bootstrap_lifecycle() {
    let harness = AdminApiHarness::start().await;
    let app = init_test_app!(harness);

    // 1. Status before bootstrap
    let status_resp = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/korgan/status")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request(),
    )
    .await;
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_json: Value = test::read_body_json(status_resp).await;
    assert_eq!(status_json["backend_mode"], "sqlite");
    assert_eq!(status_json["ready"], true);
    assert_eq!(status_json["bootstrapped"], false);
    assert_eq!(status_json["jwks"]["key_count"], 1);
    assert_eq!(status_json["jwks"]["algorithms"][0], "EdDSA");

    // 2. Invalid username returns 422 before creating user
    let bad_username_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/bootstrap")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .set_json(json!({
                "email": "root@example.com",
                "password": "StrongPassword123!",
                "username": "a"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(bad_username_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Valid bootstrap returns 201 Created
    let boot_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/bootstrap")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .set_json(json!({
                "email": "root@example.com",
                "password": "StrongPassword123!",
                "username": "root_admin"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(boot_resp.status(), StatusCode::CREATED);
    let boot_json: Value = test::read_body_json(boot_resp).await;
    assert_eq!(boot_json["email"], "root@example.com");
    assert_eq!(boot_json["username"], "root_admin");
    assert_eq!(boot_json["role"], "superadmin");

    // 4. Duplicate bootstrap returns 409 Conflict
    let dup_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/bootstrap")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .set_json(json!({
                "email": "other@example.com",
                "password": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

    // 5. Bootstrapped superadmin can immediately log in and query /api/v1/admin/users
    let login_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({
                "email": "root@example.com",
                "password": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json: Value = test::read_body_json(login_resp).await;
    let jwt = login_json["access_token"].as_str().expect("access_token");

    let list_resp = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/v1/admin/users")
            .insert_header((header::AUTHORIZATION, format!("Bearer {jwt}")))
            .to_request(),
    )
    .await;
    assert_eq!(list_resp.status(), StatusCode::OK);

    // 6. Status after bootstrap shows bootstrapped = true
    let after_status = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/korgan/status")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request(),
    )
    .await;
    assert_eq!(after_status.status(), StatusCode::OK);
    let after_json: Value = test::read_body_json(after_status).await;
    assert_eq!(after_json["bootstrapped"], true);
    assert!(after_json["user_count"].as_u64().unwrap_or(0) >= 1);

    harness.shutdown().await;
}

#[actix_web::test]
async fn admin_api_audit_verify_logs_and_tamper_detection() {
    let harness = AdminApiHarness::start().await;
    let app = init_test_app!(harness);

    // Bootstrap so audit outbox emits an entry
    let boot_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/bootstrap")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .set_json(json!({
                "email": "audit-admin@example.com",
                "password": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(boot_resp.status(), StatusCode::CREATED);

    // Wait briefly for EventWorker outbox drain to persist audit entry
    let mut logs_count = 0u64;
    for _ in 0..40 {
        let count = harness
            .runtime
            .state()
            .audit_repo()
            .count_all()
            .await
            .expect("count audit logs");
        if count >= 1 {
            logs_count = count;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(logs_count >= 1, "expected audit log entry after bootstrap");

    // GET /api/korgan/audit/verify -> 405 Method Not Allowed
    let get_verify = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/korgan/audit/verify")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request(),
    )
    .await;
    assert_eq!(get_verify.status(), StatusCode::METHOD_NOT_ALLOWED);

    // POST /api/korgan/audit/verify -> valid == true
    let verify_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/audit/verify")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request(),
    )
    .await;
    assert_eq!(verify_resp.status(), StatusCode::OK);
    let verify_json: Value = test::read_body_json(verify_resp).await;
    assert_eq!(verify_json["valid"], true);
    assert!(verify_json["verified_count"].as_u64().unwrap_or(0) >= 1);

    // Pagination bounds check
    for bad_query in ["?page=0", "?per_page=0", "?per_page=101"] {
        let bad_resp = test::call_service(
            &app,
            TestRequest::get()
                .uri(&format!("/api/korgan/audit-logs{bad_query}"))
                .insert_header((
                    header::AUTHORIZATION,
                    format!("Bearer {}", harness.admin_token),
                ))
                .to_request(),
        )
        .await;
        assert_eq!(
            bad_resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "query {bad_query}"
        );
    }

    let logs_resp = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/korgan/audit-logs?page=1&per_page=20")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request(),
    )
    .await;
    assert_eq!(logs_resp.status(), StatusCode::OK);
    let logs_json: Value = test::read_body_json(logs_resp).await;
    assert!(logs_json["items"].is_array());
    assert!(logs_json["total"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(logs_json["page"], 1);
    assert_eq!(logs_json["per_page"], 20);
    assert!(logs_json["total_pages"].as_u64().unwrap_or(0) >= 1);

    // Tamper audit_logs directly in korgan.db (simulating offline DB tampering) and verify detection
    let db_path = harness.tempdir.path().join("korgan.db");
    let conn = rusqlite::Connection::open(&db_path).expect("open korgan.db");
    let tampered_id: String = conn
        .query_row("SELECT id FROM audit_logs LIMIT 1", [], |row| row.get(0))
        .expect("select audit row id");
    conn.execute("DROP TRIGGER IF EXISTS trg_prevent_audit_log_update", [])
        .expect("drop update trigger for tamper test");
    conn.execute(
        "UPDATE audit_logs SET event_type = 'tampered_event' WHERE id = ?1",
        [&tampered_id],
    )
    .expect("tamper audit row");
    drop(conn);

    let broken_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/audit/verify")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request(),
    )
    .await;
    assert_eq!(broken_resp.status(), StatusCode::OK);
    let broken_json: Value = test::read_body_json(broken_resp).await;
    assert_eq!(broken_json["valid"], false);
    assert_eq!(broken_json["broken_link"]["log_id"], tampered_id);

    harness.shutdown().await;
}

#[actix_web::test]
async fn admin_api_unlock_user_and_validation() {
    let harness = AdminApiHarness::start().await;
    let app = init_test_app!(harness);

    // Invalid UUID and nil UUID -> 422
    for bad_id in ["not-a-uuid", "00000000-0000-0000-0000-000000000000"] {
        let resp = test::call_service(
            &app,
            TestRequest::post()
                .uri(&format!("/api/korgan/users/{bad_id}/unlock"))
                .insert_header((
                    header::AUTHORIZATION,
                    format!("Bearer {}", harness.admin_token),
                ))
                .to_request(),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "id={bad_id}"
        );
    }

    // Unknown UUIDv4 -> 404
    let missing_id = uuid::Uuid::new_v4();
    let missing_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri(&format!("/api/korgan/users/{missing_id}/unlock"))
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request(),
    )
    .await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    // Create & lock a user, verify login fails, unlock, verify login succeeds
    let email = "locked-user@example.com";
    let password = "StrongPassword123!";
    let user = harness
        .runtime
        .state()
        .bootstrap_use_case
        .execute(email, password)
        .await
        .expect("create user");

    let now = Utc::now();
    harness
        .runtime
        .state()
        .user_repo()
        .record_failed_login_atomic(&user.id, 1, now + Duration::minutes(15), now)
        .await
        .expect("lock user");

    let locked_login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({ "email": email, "password": password }))
            .to_request(),
    )
    .await;
    assert!(!locked_login.status().is_success());

    let unlock_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri(&format!("/api/korgan/users/{}/unlock", user.id))
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request(),
    )
    .await;
    assert_eq!(unlock_resp.status(), StatusCode::OK);
    let unlock_json: Value = test::read_body_json(unlock_resp).await;
    assert_eq!(unlock_json["id"], user.id.to_string());
    assert_eq!(unlock_json["email"], email);
    assert_eq!(unlock_json["unlocked"], true);

    let unlocked_login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({ "email": email, "password": password }))
            .to_request(),
    )
    .await;
    assert_eq!(unlocked_login.status(), StatusCode::OK);

    harness.shutdown().await;
}

#[actix_web::test]
async fn admin_api_concurrent_bootstrap_distinct_emails_allows_strictly_one_superadmin() {
    let harness = AdminApiHarness::start().await;
    let auth_store = web::Data::new(Mutex::new(None::<wadm::api::auth::AuthStore>));
    let app_config = web::Data::new(Mutex::new(wadm::api::config::AppConfig::default()));
    let driver_registry = web::Data::new(wadm::drivers::DriverRegistry::detect_and_init());
    let plugin_manager = web::Data::new(Arc::new(wadm::plugins::PluginManager::default_instance()));
    let plugin_store = web::Data::new(Arc::new(wadm::plugins::PluginStore::new()));
    let cluster_manager = web::Data::new(Arc::new(wadm::cluster::ClusterManager::new(
        harness.cluster_db.clone(),
    )));
    let cors_origins = harness
        .runtime
        .state()
        .settings()
        .server
        .cors_allowed_origins
        .clone();

    let app_state = harness.app_state.clone();
    let job_manager = web::Data::new(harness.job_manager.clone());
    let user_db = web::Data::new(harness.user_db.clone());
    let audit_logger = web::Data::new(harness.audit_logger.clone());
    let cluster_db = web::Data::new(harness.cluster_db.clone());
    let ssl_db = web::Data::new(harness.ssl_db.clone());
    let challenge_store = web::Data::new(harness.challenge_store.clone());
    let proxy_db = web::Data::new(harness.proxy_db.clone());
    let korgan_state = web::Data::new(harness.runtime.state());
    let korgan_context = web::Data::new(harness.runtime.context());
    let korgan_bridge = web::Data::new(harness.bridge.clone());

    let server = actix_web::HttpServer::new(move || {
        App::new()
            .app_data(app_state.clone())
            .app_data(auth_store.clone())
            .app_data(app_config.clone())
            .app_data(job_manager.clone())
            .app_data(driver_registry.clone())
            .app_data(plugin_manager.clone())
            .app_data(plugin_store.clone())
            .app_data(user_db.clone())
            .app_data(audit_logger.clone())
            .app_data(cluster_db.clone())
            .app_data(cluster_manager.clone())
            .app_data(ssl_db.clone())
            .app_data(challenge_store.clone())
            .app_data(proxy_db.clone())
            .app_data(korgan_state.clone())
            .app_data(korgan_context.clone())
            .app_data(korgan_bridge.clone())
            .wrap(build_cors_from_env(None, None, Some(&cors_origins)))
            .configure(wadm::korgan::bridge::configure_routes)
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config))
    })
    .workers(4)
    .bind(("127.0.0.1", 0))
    .expect("bind test server");

    let addr = server.addrs()[0];
    let srv = server.run();
    let srv_handle = srv.handle();
    let srv_task = tokio::spawn(srv);

    let client = reqwest::Client::new();
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for idx in 0..8usize {
        let client = client.clone();
        let barrier = Arc::clone(&barrier);
        let token = harness.admin_token.clone();
        let url = format!("http://{addr}/api/korgan/bootstrap");
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let resp = client
                .post(url)
                .bearer_auth(token)
                .json(&json!({
                    "email": format!("race-{idx}@example.com"),
                    "password": "StrongPassword123!",
                    "username": format!("race_admin_{idx}")
                }))
                .send()
                .await
                .expect("send concurrent bootstrap");
            resp.status().as_u16()
        }));
    }

    let mut statuses = Vec::with_capacity(8);
    for h in handles {
        statuses.push(h.await.expect("join race task"));
    }

    let created = statuses.iter().filter(|&&s| s == 201).count();
    let conflicts = statuses.iter().filter(|&&s| s == 409).count();
    assert_eq!(
        created, 1,
        "expected strictly 1x 201, got statuses={statuses:?}"
    );
    assert_eq!(
        conflicts, 7,
        "expected strictly 7x 409, got statuses={statuses:?}"
    );

    let user_count = harness
        .runtime
        .state()
        .user_repo()
        .count_all()
        .await
        .expect("count_all");
    assert_eq!(user_count, 1, "expected strictly 1 admin user in DB");
    assert!(harness
        .runtime
        .state()
        .user_repo()
        .has_admin_user()
        .await
        .expect("has_admin_user"));

    srv_handle.stop(true).await;
    let _ = srv_task.await;
    harness.shutdown().await;
}

#[actix_web::test]
async fn admin_api_bootstrap_colliding_username_returns_409_without_creating_admin() {
    let harness = AdminApiHarness::start().await;
    let app = init_test_app!(harness);

    // 1. Pre-existing regular user claims username "root_admin"
    let reg_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/register")
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({
                "email": "regular@example.com",
                "password": "StrongPassword123!",
                "username": "root_admin"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(reg_resp.status(), StatusCode::CREATED);

    // 2. Bootstrap with colliding username must return 409 AND leave has_admin_user() == false
    let conflict_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/bootstrap")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .set_json(json!({
                "email": "super@example.com",
                "password": "StrongPassword123!",
                "username": "root_admin"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    assert!(
        !harness
            .runtime
            .state()
            .user_repo()
            .has_admin_user()
            .await
            .expect("has_admin_user after username conflict"),
        "colliding username bootstrap must NOT leave a superadmin in DB"
    );
    assert_eq!(
        harness
            .runtime
            .state()
            .user_repo()
            .count_all()
            .await
            .expect("count_all"),
        1
    );

    // 3. Subsequent clean bootstrap must succeed with 201 Created
    let ok_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/bootstrap")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .set_json(json!({
                "email": "super@example.com",
                "password": "StrongPassword123!",
                "username": "clean_superadmin"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::CREATED);
    assert!(harness
        .runtime
        .state()
        .user_repo()
        .has_admin_user()
        .await
        .expect("has_admin_user after clean bootstrap"));

    harness.shutdown().await;
}

#[actix_web::test]
async fn admin_api_accepts_korgan_eddsa_superadmin_and_rejects_korgan_user() {
    let harness = AdminApiHarness::start().await;
    let app = init_test_app!(harness);

    // Seed Korgan Superadmin and plain Korgan User
    let sa_email = "korgan-sa@example.com";
    let sa_pw = "SuperAdminPass123!";
    harness
        .runtime
        .state()
        .bootstrap_use_case
        .execute(sa_email, sa_pw)
        .await
        .expect("bootstrap korgan superadmin");

    let user_email = "korgan-user@example.com";
    let user_pw = "PlainUserPass123!";
    let mut plain_user = ::korgan::domain::entities::User::with_password(
        ::korgan::domain::value_objects::EmailAddress::parse(user_email).expect("email"),
        None,
        harness
            .runtime
            .state()
            .password_hasher
            .hash_password(&::korgan::domain::value_objects::RawPassword::new(user_pw).expect("pw"))
            .await
            .expect("hash pw"),
    );
    plain_user.verify_email(Utc::now());
    harness
        .runtime
        .state()
        .user_repo()
        .create(&plain_user)
        .await
        .expect("create plain user");

    let sa_login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({ "email": sa_email, "password": sa_pw }))
            .to_request(),
    )
    .await;
    assert_eq!(sa_login.status(), StatusCode::OK);
    let sa_jwt = test::read_body_json::<Value, _>(sa_login).await["access_token"]
        .as_str()
        .expect("sa access_token")
        .to_owned();

    let user_login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({ "email": user_email, "password": user_pw }))
            .to_request(),
    )
    .await;
    assert_eq!(user_login.status(), StatusCode::OK);
    let user_jwt = test::read_body_json::<Value, _>(user_login).await["access_token"]
        .as_str()
        .expect("user access_token")
        .to_owned();

    // Korgan User -> 403 Forbidden on all 5 /api/korgan/* endpoints
    let user_unlock_path = format!("/api/korgan/users/{}/unlock", plain_user.id);
    for (method, path) in [
        ("GET", "/api/korgan/status"),
        ("POST", "/api/korgan/bootstrap"),
        ("POST", "/api/korgan/audit/verify"),
        ("GET", "/api/korgan/audit-logs"),
        ("POST", user_unlock_path.as_str()),
    ] {
        let req = match method {
            "GET" => TestRequest::get()
                .uri(path)
                .insert_header((header::AUTHORIZATION, format!("Bearer {user_jwt}")))
                .to_request(),
            _ if path == "/api/korgan/bootstrap" => TestRequest::post()
                .uri(path)
                .insert_header((header::AUTHORIZATION, format!("Bearer {user_jwt}")))
                .set_json(json!({ "email": "x@example.com", "password": "StrongPassword123!" }))
                .to_request(),
            _ => TestRequest::post()
                .uri(path)
                .insert_header((header::AUTHORIZATION, format!("Bearer {user_jwt}")))
                .to_request(),
        };
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "User {method} {path}");
    }

    // Korgan Superadmin -> 200 OK (and 409 Conflict on already-bootstrapped /bootstrap)
    let sa_status = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/korgan/status")
            .insert_header((header::AUTHORIZATION, format!("Bearer {sa_jwt}")))
            .to_request(),
    )
    .await;
    assert_eq!(sa_status.status(), StatusCode::OK);

    let sa_boot = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/bootstrap")
            .insert_header((header::AUTHORIZATION, format!("Bearer {sa_jwt}")))
            .set_json(json!({ "email": "dup@example.com", "password": "StrongPassword123!" }))
            .to_request(),
    )
    .await;
    assert_eq!(sa_boot.status(), StatusCode::CONFLICT);

    let sa_verify = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/korgan/audit/verify")
            .insert_header((header::AUTHORIZATION, format!("Bearer {sa_jwt}")))
            .to_request(),
    )
    .await;
    assert_eq!(sa_verify.status(), StatusCode::OK);

    let sa_logs = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/korgan/audit-logs?page=1&per_page=10")
            .insert_header((header::AUTHORIZATION, format!("Bearer {sa_jwt}")))
            .to_request(),
    )
    .await;
    assert_eq!(sa_logs.status(), StatusCode::OK);

    let sa_unlock = test::call_service(
        &app,
        TestRequest::post()
            .uri(&user_unlock_path)
            .insert_header((header::AUTHORIZATION, format!("Bearer {sa_jwt}")))
            .to_request(),
    )
    .await;
    assert_eq!(sa_unlock.status(), StatusCode::OK);

    harness.shutdown().await;
}
