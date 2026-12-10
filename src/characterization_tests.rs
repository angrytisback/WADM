//! Characterization Safety-Net Test Suite for WADM
//!
//! Validates the end-to-end Actix-Web HTTP pipeline across authentication,
//! monitoring, jobs, and proxy services using in-memory databases and state.

use actix_cors::Cors;
use actix_web::{
    dev::ServiceResponse,
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use sysinfo::{Networks, System};

use crate::api::auth::{Claims, LOGIN_RATE_LIMITER};
use crate::api::monitor::AppState;
use crate::auth::models::UserRole;
use crate::auth::UserDatabase;
use crate::middleware::Auth;
use crate::proxy::{ProxyDatabase, ProxyRoute};

pub struct TestHarness {
    pub app_state: web::Data<AppState>,
    pub user_db: Arc<UserDatabase>,
    pub job_db: Arc<crate::api::jobs::JobDatabase>,
    pub job_manager: Arc<crate::api::jobs::JobManager>,
    pub proxy_db: Arc<ProxyDatabase>,
    pub cluster_db: Arc<crate::cluster::ClusterDatabase>,
    pub ssl_db: Arc<crate::ssl::SslDatabase>,
    pub audit_logger: Arc<crate::audit::AuditLogger>,
    pub challenge_store: crate::ssl::AcmeChallengeStore,

    pub admin_token: String,
    pub operator_token: String,
    pub viewer_token: String,
    pub expired_token: String,
    pub revoked_token: String,
}

impl TestHarness {
    pub fn mint_token(username: &str, role: UserRole, exp_offset_secs: i64) -> String {
        let now = Utc::now().timestamp();
        let claims = Claims {
            sub: username.to_string(),
            role,
            iat: now as usize,
            exp: (now + exp_offset_secs) as usize,
            jti: Some(uuid::Uuid::new_v4().to_string()),
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(crate::api::auth::JWT_SECRET.as_slice()),
        )
        .expect("Failed to encode JWT token")
    }

    pub fn new() -> Self {
        LOGIN_RATE_LIMITER.reset_ip("127.0.0.1");

        let user_db = Arc::new(UserDatabase::new_in_memory().expect("in-memory user db"));
        let job_db =
            Arc::new(crate::api::jobs::JobDatabase::new_in_memory().expect("in-memory job db"));
        let ssl_db = Arc::new(crate::ssl::SslDatabase::new_in_memory().expect("in-memory ssl db"));
        let proxy_db = Arc::new(ProxyDatabase::new_in_memory().expect("in-memory proxy db"));
        let cluster_db = Arc::new(
            crate::cluster::ClusterDatabase::new_in_memory().expect("in-memory cluster db"),
        );
        let audit_logger =
            Arc::new(crate::audit::AuditLogger::new_in_memory().expect("in-memory audit logger"));
        let challenge_store = crate::ssl::create_challenge_store();

        let job_manager = crate::api::jobs::JobManager::new_with_ssl(
            job_db.clone(),
            challenge_store.clone(),
            ssl_db.clone(),
        );

        // Seed users in UserDatabase
        user_db
            .create_user("admin", "AdminPass123!", UserRole::Admin)
            .expect("create admin");
        user_db
            .create_user("operator", "OperatorPass123!", UserRole::Operator)
            .expect("create operator");
        user_db
            .create_user("viewer", "ViewerPass123!", UserRole::Viewer)
            .expect("create viewer");

        // Mint tokens
        let admin_token = Self::mint_token("admin", UserRole::Admin, 7200);
        let operator_token = Self::mint_token("operator", UserRole::Operator, 7200);
        let viewer_token = Self::mint_token("viewer", UserRole::Viewer, 7200);
        let expired_token = Self::mint_token("admin", UserRole::Admin, -3600);
        let revoked_token = Self::mint_token("revoked_user", UserRole::Admin, 7200);

        // Revoke the revoked token
        let token_hash = crate::auth::hash_token(&revoked_token);
        user_db
            .revoke_token(
                &token_hash,
                None,
                "revoked_user",
                Utc::now().timestamp() + 7200,
            )
            .expect("revoke token");

        let sys = System::new_all();
        let networks = Networks::new_with_refreshed_list();
        let (metrics_sender, _) =
            tokio::sync::broadcast::channel::<crate::api::monitor::SystemStats>(32);
        let app_state = web::Data::new(AppState {
            sys: Mutex::new(sys),
            networks: Mutex::new(networks),
            metrics_sender,
        });

        Self {
            app_state,
            user_db,
            job_db,
            job_manager,
            proxy_db,
            cluster_db,
            ssl_db,
            audit_logger,
            challenge_store,
            admin_token,
            operator_token,
            viewer_token,
            expired_token,
            revoked_token,
        }
    }

    pub async fn create_service(
        &self,
    ) -> impl actix_web::dev::Service<
        actix_http::Request,
        Response = ServiceResponse<impl actix_web::body::MessageBody>,
        Error = actix_web::Error,
    > {
        let auth_store = web::Data::new(Mutex::new(None::<crate::api::auth::AuthStore>));
        let app_config = web::Data::new(Mutex::new(crate::api::config::AppConfig::default()));
        let driver_registry = web::Data::new(crate::drivers::DriverRegistry::detect_and_init());
        let plugin_manager =
            web::Data::new(Arc::new(crate::plugins::PluginManager::default_instance()));
        let plugin_store = web::Data::new(Arc::new(crate::plugins::PluginStore::new()));
        let cluster_manager =
            web::Data::new(crate::cluster::ClusterManager::new(self.cluster_db.clone()));

        test::init_service(
            App::new()
                .app_data(self.app_state.clone())
                .app_data(auth_store)
                .app_data(app_config)
                .app_data(web::Data::new(self.job_manager.clone()))
                .app_data(driver_registry)
                .app_data(plugin_manager)
                .app_data(plugin_store)
                .app_data(web::Data::new(self.user_db.clone()))
                .app_data(web::Data::new(self.audit_logger.clone()))
                .app_data(web::Data::new(self.cluster_db.clone()))
                .app_data(cluster_manager)
                .app_data(web::Data::new(self.ssl_db.clone()))
                .app_data(web::Data::new(self.challenge_store.clone()))
                .app_data(web::Data::new(self.proxy_db.clone()))
                .wrap(Cors::default())
                .wrap(
                    actix_web::middleware::DefaultHeaders::new()
                        .add(("X-Content-Type-Options", "nosniff"))
                        .add(("X-Frame-Options", "DENY"))
                        .add(("Referrer-Policy", "strict-origin-when-cross-origin"))
                        .add((
                            "Permissions-Policy",
                            "geolocation=(), microphone=(), camera=()",
                        )),
                )
                .route("/api/health", web::get().to(crate::health_check))
                .route(
                    "/.well-known/acme-challenge/{token}",
                    web::get().to(crate::api::ssl::acme_challenge_handler),
                )
                .service(web::scope("/api").wrap(Auth).configure(crate::api::config))
                .service(
                    web::resource(["/apps/{app_id}", "/apps/{app_id}/{tail:.*}"])
                        .route(web::route().to(crate::proxy::proxy_subpath_handler)),
                )
                .default_service(web::to(crate::proxy::proxy_domain_or_static_handler)),
        )
        .await
    }
}

// ============================================================================
// Pillar 1: Authentication & Authorization Flow
// ============================================================================

#[actix_web::test]
async fn test_auth_01_health_public_bypass() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get().uri("/api/health").to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["status"], "ok");
}

#[actix_web::test]
async fn test_auth_02_auth_status_public_bypass() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get().uri("/api/auth/status").to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert!(body.get("setup_required").is_some());
}

#[actix_web::test]
async fn test_auth_03_login_invalid_credentials() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let payload = serde_json::json!({
        "username": "viewer",
        "password": "WrongPassword!"
    });
    let req = TestRequest::post()
        .uri("/api/auth/login")
        .set_json(&payload)
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn test_auth_04_login_success() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let payload = serde_json::json!({
        "username": "viewer",
        "password": "ViewerPass123!"
    });
    let req = TestRequest::post()
        .uri("/api/auth/login")
        .set_json(&payload)
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key(header::SET_COOKIE));
    let cookie_val = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cookie_val.contains("wadm_token"));

    let body: Value = test::read_body_json(resp).await;
    assert!(body.get("token").is_some());
    assert_eq!(body["username"], "viewer");
    assert_eq!(body["role"], "viewer");
}

#[actix_web::test]
async fn test_auth_05_protected_route_missing_token() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get().uri("/api/stats").to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "Missing or invalid token");
}

#[actix_web::test]
async fn test_auth_06_protected_route_invalid_token() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/stats")
        .insert_header((header::AUTHORIZATION, "Bearer invalid.jwt.garbage"))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "Invalid token");
}

#[actix_web::test]
async fn test_auth_07_protected_route_expired_token() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/stats")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.expired_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "Invalid token");
}

#[actix_web::test]
async fn test_auth_08_protected_route_revoked_token() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/stats")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.revoked_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "Token has been revoked");
}

#[actix_web::test]
async fn test_auth_09_me_bearer_token() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/auth/me")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["username"], "admin");
    assert_eq!(body["role"], "admin");
}

#[actix_web::test]
async fn test_auth_10_me_cookie_token() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/auth/me")
        .insert_header((
            header::COOKIE,
            format!("wadm_token={}", harness.operator_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["username"], "operator");
    assert_eq!(body["role"], "operator");
}

#[actix_web::test]
async fn test_auth_11_logout_revokes_token() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;

    // 1. Verify token works before logout
    let req1 = TestRequest::get()
        .uri("/api/stats")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp1 = test::call_service(&app, req1).await;
    assert_eq!(resp1.status(), StatusCode::OK);

    // 2. Call logout with token
    let req2 = TestRequest::post()
        .uri("/api/auth/logout")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp2 = test::call_service(&app, req2).await;
    assert_eq!(resp2.status(), StatusCode::OK);

    // 3. Verify token is now rejected as revoked
    let req3 = TestRequest::get()
        .uri("/api/stats")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp3 = test::call_service(&app, req3).await;
    assert_eq!(resp3.status(), StatusCode::UNAUTHORIZED);
    let body3: Value = test::read_body_json(resp3).await;
    assert_eq!(body3["error"], "Token has been revoked");
}

#[actix_web::test]
async fn test_auth_12_role_rbac_viewer_cannot_create_user() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let payload = serde_json::json!({
        "username": "unauthorized_user",
        "password": "Password123!",
        "role": "operator"
    });
    let req = TestRequest::post()
        .uri("/api/users")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.viewer_token),
        ))
        .set_json(&payload)
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// ============================================================================
// Pillar 2: System Stats & Monitoring
// ============================================================================

#[actix_web::test]
async fn test_stat_01_stats_json_schema() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/stats")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert!(body.get("cpu_usage").is_some());
    assert!(body.get("ram_total").is_some());
    assert!(body.get("disk_total").is_some());
    assert!(body.get("gpus").is_some());
}

#[actix_web::test]
async fn test_stat_02_system_detailed_info() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/system")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert!(body.is_object());
}

#[actix_web::test]
async fn test_stat_03_stats_concurrent_lock_safety() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;

    for _ in 0..10 {
        let req = TestRequest::get()
            .uri("/api/stats")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", harness.admin_token),
            ))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

// ============================================================================
// Pillar 3: Background Jobs Service
// ============================================================================

#[actix_web::test]
async fn test_job_01_list_jobs_empty() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/jobs")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body, serde_json::json!([]));
}

#[actix_web::test]
async fn test_job_02_get_nonexistent_job() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/jobs/nonexistent-job-id")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn test_job_03_get_seeded_job() {
    let harness = TestHarness::new();
    harness
        .job_db
        .create_job("char-job-001", "ssl_renewal")
        .expect("create job in db");

    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/jobs/char-job-001")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["id"], "char-job-001");
    assert_eq!(body["job_type"], "ssl_renewal");
}

// ============================================================================
// Pillar 4: Reverse Proxy & Embedded Assets
// ============================================================================

#[actix_web::test]
async fn test_prx_01_root_index_html() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get().uri("/").to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    assert!(ct.contains("text/html"));
}

#[actix_web::test]
async fn test_prx_02_spa_fallback() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get().uri("/dashboard").to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    assert!(ct.contains("text/html"));
}

#[actix_web::test]
async fn test_prx_03_list_proxy_routes() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/api/proxy/routes")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.operator_token),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body, serde_json::json!([]));
}

#[actix_web::test]
async fn test_prx_04_create_proxy_route() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let route_payload = ProxyRoute {
        id: "test-route-1".to_string(),
        app_id: "test-app".to_string(),
        domain: None,
        path_prefix: Some("/test-app".to_string()),
        target_url: "http://127.0.0.1:8080".to_string(),
        websocket_support: true,
        created_at: Utc::now().to_rfc3339(),
    };
    let req = TestRequest::post()
        .uri("/api/proxy/routes")
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .set_json(&route_payload)
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["id"], "test-route-1");
    assert_eq!(body["app_id"], "test-app");
}

#[actix_web::test]
async fn test_prx_05_unrouted_app_prefix() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let req = TestRequest::get()
        .uri("/apps/unregistered-app/subpath")
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "Not Found");
    let msg = body["message"].as_str().unwrap_or_default();
    assert!(msg.contains("No active reverse proxy route found"));
}

#[actix_web::test]
async fn test_prx_06_subpath_without_trailing_slash_redirects_to_slash() {
    let harness = TestHarness::new();
    harness
        .proxy_db
        .create_or_update_route(&ProxyRoute {
            id: "route-vw".to_string(),
            app_id: "vaultwarden".to_string(),
            domain: None,
            path_prefix: Some("/apps/vaultwarden".to_string()),
            target_url: "http://127.0.0.1:18080".to_string(),
            websocket_support: true,
            created_at: Utc::now().to_rfc3339(),
        })
        .unwrap();
    let app = harness.create_service().await;

    let req = TestRequest::get().uri("/apps/vaultwarden").to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/apps/vaultwarden/")
    );

    let req_qs = TestRequest::get()
        .uri("/apps/vaultwarden?tab=login")
        .to_request();
    let resp_qs = test::call_service(&app, req_qs).await;
    assert_eq!(resp_qs.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        resp_qs
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/apps/vaultwarden/?tab=login")
    );
}

// ============================================================================
// RBAC regression: endpoints that used to be reachable by any authenticated user
// ============================================================================

async fn status_for(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<impl actix_web::body::MessageBody>,
        Error = actix_web::Error,
    >,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: &str,
) -> StatusCode {
    let mut req = match method {
        "POST" => TestRequest::post(),
        "DELETE" => TestRequest::delete(),
        _ => TestRequest::get(),
    }
    .uri(uri)
    .insert_header((header::AUTHORIZATION, format!("Bearer {token}")));
    if let Some(b) = body {
        req = req.set_json(&b);
    }
    test::call_service(app, req.to_request()).await.status()
}

async fn status_text(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<impl actix_web::body::MessageBody>,
        Error = actix_web::Error,
    >,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: &str,
) -> (StatusCode, String) {
    let mut req = match method {
        "POST" => TestRequest::post(),
        "DELETE" => TestRequest::delete(),
        _ => TestRequest::get(),
    }
    .uri(uri)
    .insert_header((header::AUTHORIZATION, format!("Bearer {token}")));
    if let Some(b) = body {
        req = req.set_json(&b);
    }
    let resp = test::call_service(app, req.to_request()).await;
    let status = resp.status();
    let bytes = test::read_body(resp).await;
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[actix_web::test]
async fn test_rbac_privileged_endpoints_reject_viewer() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let cmd = serde_json::json!({ "cmd": "id" });
    let svc = serde_json::json!({ "action": "restart" });

    // (method, uri, body): admin-only or operator-only; a Viewer must always get 403.
    let cases: Vec<(&str, &str, Option<Value>)> = vec![
        ("GET", "/api/files/list?path=/etc", None),
        ("GET", "/api/files/read?path=/etc/hostname", None),
        ("GET", "/api/files/download?path=/etc/hostname", None),
        ("GET", "/api/logs", None),
        ("GET", "/api/audit-logs", None),
        ("GET", "/api/system/users", None),
        ("GET", "/api/system/groups", None),
        ("GET", "/api/services/ssh/logs", None),
        ("GET", "/api/processes", None),
        ("GET", "/api/jobs", None),
        ("GET", "/api/jobs/job-1", None),
        ("GET", "/api/jobs/job-1/stream", None),
        ("GET", "/api/cluster/nodes/node-1/jobs", None),
        ("POST", "/api/cluster/nodes/generate-token", None),
        ("DELETE", "/api/cluster/nodes/node-1", None),
        (
            "POST",
            "/api/cluster/nodes/node-1/command",
            Some(cmd.clone()),
        ),
        ("POST", "/api/cluster/nodes/node-1/jobs", Some(cmd)),
        ("POST", "/api/cluster/nodes/node-1/services/ssh", Some(svc)),
        ("GET", "/api/db", None),
        ("GET", "/api/db/postgres/app/tables", None),
        ("GET", "/api/db/postgres/app/users/data", None),
        ("GET", "/api/db/postgres/app/backups", None),
        ("GET", "/api/db/postgres/app/backups/x.sql/download", None),
    ];
    for (method, uri, body) in cases {
        let (status, text) = status_text(&app, method, uri, body, &harness.viewer_token).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "viewer must not reach {method} {uri}: {text}"
        );
    }
}

#[actix_web::test]
async fn test_rbac_admin_only_endpoints_reject_operator() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let cmd = serde_json::json!({ "cmd": "id" });

    let cases: Vec<(&str, &str, Option<Value>)> = vec![
        ("POST", "/api/cluster/nodes/generate-token", None),
        ("DELETE", "/api/cluster/nodes/node-1", None),
        (
            "POST",
            "/api/cluster/nodes/node-1/command",
            Some(cmd.clone()),
        ),
        ("POST", "/api/cluster/nodes/node-1/jobs", Some(cmd)),
        ("GET", "/api/db/postgres/app/users/data", None),
        ("GET", "/api/db/postgres/app/backups", None),
        ("GET", "/api/db/postgres/app/backups/x.sql/download", None),
    ];
    for (method, uri, body) in cases {
        let status = status_for(&app, method, uri, body, &harness.operator_token).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "operator must not reach {method} {uri}"
        );
    }
}

#[actix_web::test]
async fn test_rbac_admin_still_reaches_privileged_endpoints() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    for uri in [
        "/api/logs",
        "/api/audit-logs",
        "/api/system/users",
        "/api/db",
    ] {
        let status = status_for(&app, "GET", uri, None, &harness.admin_token).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "admin must reach GET {uri}");
        assert_ne!(
            status,
            StatusCode::UNAUTHORIZED,
            "admin must reach GET {uri}"
        );
    }
    let status = status_for(
        &app,
        "POST",
        "/api/cluster/nodes/generate-token",
        None,
        &harness.admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[actix_web::test]
async fn test_app_status_readable_by_viewer_without_secrets() {
    let harness = TestHarness::new();
    let app = harness.create_service().await;
    let (status, text) =
        status_text(&app, "GET", "/api/apps/status", None, &harness.viewer_token).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "viewer must read app status: {text}"
    );
    let parsed: Value = serde_json::from_str(&text).expect("status JSON");
    let entries = parsed.as_array().expect("array of app statuses");
    assert!(!entries.is_empty());
    assert!(entries
        .iter()
        .all(|e| e.get("installed").is_some() && e.get("id").is_some()));
    assert!(
        !text.contains("credentials"),
        "status endpoint must not leak credentials: {text}"
    );
}
