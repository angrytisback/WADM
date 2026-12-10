//! Integration tests for F5–F12: Actix-Web <-> Axum HTTP bridge, all 42 Korgan routes,
//! multi-Set-Cookie preservation, unified CORS, Auth middleware bypass & EdDSA JWT bridge,
//! and RFC 9457 ProblemDetails fidelity.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Once, OnceLock};

use actix_web::{
    http::{header, Method, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::Utc;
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

struct BridgeHarness {
    _tempdir: TempDir,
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
}

impl BridgeHarness {
    async fn start() -> Self {
        ensure_test_env();
        let tempdir = TempDir::new().expect("create tempdir");
        let runtime = KorganRuntime::start_with_data_dir(tempdir.path().to_path_buf())
            .await
            .expect("start KorganRuntime");
        // The contract tests below exercise public registration, which is closed by
        // default; the closed-by-default behavior has its own test.
        let bridge = KorganBridge::new(&runtime.state())
            .expect("build KorganBridge")
            .with_registration_open(true);

        let wadm_db = tempdir.path().join("wadm_test.db");
        let user_db = Arc::new(UserDatabase::new(wadm_db.clone()).expect("user db"));
        user_db
            .create_user("admin", "AdminPass123!", UserRole::Admin)
            .expect("seed admin");
        let admin_token = mint_wadm_token("admin", UserRole::Admin);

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
            _tempdir: tempdir,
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
                .route("/api/health", web::get().to(wadm::health_check))
                .configure(wadm::korgan::bridge::configure_routes)
                .service(web::scope("/api").wrap(Auth).configure(wadm::api::config))
                .default_service(web::to(wadm::proxy::proxy_domain_or_static_handler)),
        )
        .await
    }};
}

fn peer_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 45678))
}

#[actix_web::test]
async fn all_42_korgan_routes_reach_korgan_and_never_hit_spa_fallback() {
    let harness = BridgeHarness::start().await;
    let app = init_test_app!(harness);

    let api_routes: Vec<(Method, &str)> = vec![
        (Method::POST, "/api/v1/auth/register"),
        (Method::POST, "/api/v1/auth/login"),
        (Method::POST, "/api/v1/auth/mfa/verify"),
        (Method::POST, "/api/v1/auth/refresh"),
        (Method::POST, "/api/v1/auth/verify-email"),
        (Method::POST, "/api/v1/auth/logout"),
        (Method::POST, "/api/v1/auth/ws-ticket"),
        (Method::POST, "/api/v1/auth/ws-ticket/verify"),
        (Method::GET, "/api/v1/auth/oauth/google/url"),
        (Method::GET, "/api/v1/auth/oauth/google/callback"),
        (Method::POST, "/api/v1/auth/oauth/apple/callback"),
        (Method::POST, "/api/v1/auth/passkeys/register/start"),
        (Method::POST, "/api/v1/auth/passkeys/register/finish"),
        (Method::POST, "/api/v1/auth/passkeys/login/start"),
        (Method::POST, "/api/v1/auth/passkeys/login/finish"),
        (Method::GET, "/api/v1/users/me/passkeys"),
        (
            Method::DELETE,
            "/api/v1/users/me/passkeys/00000000-0000-0000-0000-000000000001",
        ),
        (Method::POST, "/api/v1/password/forgot"),
        (Method::POST, "/api/v1/password/reset"),
        (Method::POST, "/api/v1/password/change"),
        (Method::POST, "/api/v1/mfa/setup"),
        (Method::POST, "/api/v1/mfa/enable"),
        (Method::POST, "/api/v1/mfa/disable"),
        (Method::GET, "/api/v1/sessions"),
        (Method::DELETE, "/api/v1/sessions"),
        (
            Method::DELETE,
            "/api/v1/sessions/00000000-0000-0000-0000-000000000001",
        ),
        (Method::GET, "/api/v1/users/me"),
        (Method::PATCH, "/api/v1/users/me"),
        (Method::DELETE, "/api/v1/users/me"),
        (Method::POST, "/api/v1/users/me/deletion/cancel"),
        (Method::GET, "/api/v1/users/me/export"),
        (Method::GET, "/api/v1/admin/users"),
        (
            Method::POST,
            "/api/v1/admin/users/00000000-0000-0000-0000-000000000001/ban",
        ),
        (
            Method::POST,
            "/api/v1/admin/users/00000000-0000-0000-0000-000000000001/unban",
        ),
    ];
    assert_eq!(api_routes.len(), 34);

    for (idx, (method, path)) in api_routes.into_iter().enumerate() {
        let mut req = TestRequest::default()
            .method(method.clone())
            .uri(path)
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .insert_header(("X-Forwarded-For", format!("10.10.0.{}", idx + 1)));

        if method == Method::POST || method == Method::PATCH {
            req = req
                .insert_header((header::CONTENT_TYPE, "application/json"))
                .set_payload("{}");
        }

        let resp = test::call_service(&app, req.to_request()).await;
        let status = resp.status();
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body_bytes = test::read_body(resp).await;
        let body_str = String::from_utf8_lossy(&body_bytes);

        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "route {method} {path} returned 404 (not matched)"
        );
        assert!(
            !ct.starts_with("text/html"),
            "route {method} {path} hit SPA fallback HTML: {ct}"
        );
        assert!(
            !body_str.contains("Missing or invalid token"),
            "route {method} {path} was wrongly intercepted by WADM Auth"
        );
    }

    let ops_routes = vec![
        ("/health", StatusCode::OK, "application/json"),
        ("/health/live", StatusCode::OK, "application/json"),
        ("/health/ready", StatusCode::OK, "application/json"),
        ("/metrics", StatusCode::OK, "text/plain"),
        ("/.well-known/jwks.json", StatusCode::OK, "application/json"),
        ("/openapi.json", StatusCode::OK, "application/json"),
        ("/api-docs/openapi.json", StatusCode::OK, "application/json"),
        ("/docs", StatusCode::OK, "text/html"),
    ];
    assert_eq!(ops_routes.len(), 8);

    for (path, expected_status, expected_ct_prefix) in ops_routes {
        let req = TestRequest::get()
            .uri(path)
            .peer_addr(peer_addr())
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), expected_status, "path {path}");
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.starts_with(expected_ct_prefix),
            "path {path} content-type '{ct}' did not start with '{expected_ct_prefix}'"
        );
    }

    harness.shutdown().await;
}

#[actix_web::test]
async fn bridge_preserves_multi_set_cookie_and_rotates_on_refresh_and_logout() {
    let harness = BridgeHarness::start().await;
    let app = init_test_app!(harness);

    let email = "cookie-user@example.com";
    let password = "StrongPassword123!";
    harness
        .runtime
        .state()
        .bootstrap_use_case
        .execute(email, password)
        .await
        .expect("create active user via bootstrap");

    let login_req = TestRequest::post()
        .uri("/api/v1/auth/login")
        .peer_addr(peer_addr())
        .insert_header(("Origin", "http://localhost:5173"))
        .insert_header(("X-Client-Type", "web"))
        .set_json(json!({ "email": email, "password": password }))
        .to_request();

    let login_resp = test::call_service(&app, login_req).await;
    assert_eq!(login_resp.status(), StatusCode::OK);

    let set_cookies: Vec<String> = login_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    assert!(
        set_cookies.len() >= 2,
        "expected >= 2 Set-Cookie headers, got {set_cookies:?}"
    );
    assert!(set_cookies
        .iter()
        .any(|c| c.starts_with("__Host-access_token=")));
    assert!(set_cookies
        .iter()
        .any(|c| c.starts_with("__Host-refresh_token=")));

    let cookie_pair: String = set_cookies
        .iter()
        .filter_map(|c| c.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    let refresh_req = TestRequest::post()
        .uri("/api/v1/auth/refresh")
        .peer_addr(peer_addr())
        .insert_header(("Origin", "http://localhost:5173"))
        .insert_header(("X-Client-Type", "web"))
        .insert_header((header::COOKIE, cookie_pair.clone()))
        .to_request();
    let refresh_resp = test::call_service(&app, refresh_req).await;
    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let refresh_cookies: Vec<String> = refresh_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    assert!(refresh_cookies.len() >= 2);

    let refreshed_pair: String = refresh_cookies
        .iter()
        .filter_map(|c| c.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    let logout_req = TestRequest::post()
        .uri("/api/v1/auth/logout")
        .peer_addr(peer_addr())
        .insert_header(("Origin", "http://localhost:5173"))
        .insert_header(("X-Client-Type", "web"))
        .insert_header((header::COOKIE, refreshed_pair))
        .to_request();
    let logout_resp = test::call_service(&app, logout_req).await;
    assert_eq!(logout_resp.status(), StatusCode::NO_CONTENT);
    let cleared_cookies: Vec<String> = logout_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    assert!(cleared_cookies.len() >= 2);
    assert!(cleared_cookies.iter().all(|c| c.contains("Max-Age=0")));

    harness.shutdown().await;
}

#[actix_web::test]
async fn cors_preflight_and_single_origin_header_behavior() {
    let harness = BridgeHarness::start().await;
    let app = init_test_app!(harness);

    let preflight_req = TestRequest::default()
        .method(Method::OPTIONS)
        .uri("/api/v1/users/me")
        .peer_addr(peer_addr())
        .insert_header(("Origin", "http://localhost:5173"))
        .insert_header(("Access-Control-Request-Method", "PATCH"))
        .insert_header((
            "Access-Control-Request-Headers",
            "X-Client-Type,X-Csrf-Token,X-Device-Name,X-Request-Id",
        ))
        .to_request();
    let preflight_resp = test::call_service(&app, preflight_req).await;
    assert!(
        preflight_resp.status().is_success(),
        "preflight status: {}",
        preflight_resp.status()
    );

    let allow_methods = preflight_resp
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_METHODS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        allow_methods.contains("PUT"),
        "allow_methods={allow_methods}"
    );
    assert!(
        allow_methods.contains("PATCH"),
        "allow_methods={allow_methods}"
    );

    let allow_headers = preflight_resp
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    for expected in [
        "x-client-type",
        "x-csrf-token",
        "x-device-name",
        "x-request-id",
    ] {
        assert!(
            allow_headers.contains(expected),
            "missing '{expected}' in allow_headers='{allow_headers}'"
        );
    }

    let get_req = TestRequest::get()
        .uri("/api/v1/users/me")
        .peer_addr(peer_addr())
        .insert_header(("Origin", "http://localhost:5173"))
        .to_request();
    let get_resp = test::call_service(&app, get_req).await;
    assert_eq!(get_resp.status(), StatusCode::UNAUTHORIZED);

    let acao_count = get_resp
        .headers()
        .get_all(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .count();
    assert_eq!(
        acao_count, 1,
        "expected exactly 1 Access-Control-Allow-Origin header"
    );

    let expose_headers = get_resp
        .headers()
        .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    for expected in [
        "x-request-id",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
        "retry-after",
    ] {
        assert!(
            expose_headers.contains(expected),
            "missing '{expected}' in expose_headers='{expose_headers}'"
        );
    }

    harness.shutdown().await;
}

#[actix_web::test]
async fn auth_middleware_traversal_guard_and_korgan_eddsa_jwt_bridge() {
    let harness = BridgeHarness::start().await;
    let app = init_test_app!(harness);

    // 1. Traversal must NOT reach /api/users or bypass WADM Auth:
    //    - Full router sends `/api/v1/../users` to Korgan (404 ProblemDetails), never WADM `/api/users`
    let traversal_req = TestRequest::get()
        .uri("/api/v1/../users")
        .peer_addr(peer_addr())
        .to_request();
    let traversal_resp = test::call_service(&app, traversal_req).await;
    assert_eq!(traversal_resp.status(), StatusCode::NOT_FOUND);

    //    - Traversal inside `/api` scope (e.g., `/api/auth/login/../users`) hits Auth and gets 401
    let scope_traversal_req = TestRequest::get()
        .uri("/api/auth/login/../users")
        .peer_addr(peer_addr())
        .to_request();
    let scope_traversal_resp = test::call_service(&app, scope_traversal_req).await;
    assert_eq!(scope_traversal_resp.status(), StatusCode::UNAUTHORIZED);

    //    - Direct Auth middleware check on `/api/v1/../users` rejects with 401
    let auth_only_app = test::init_service(
        App::new()
            .wrap(Auth)
            .default_service(web::to(wadm::health_check)),
    )
    .await;
    let auth_traversal_resp = test::call_service(
        &auth_only_app,
        TestRequest::get().uri("/api/v1/../users").to_request(),
    )
    .await;
    assert_eq!(auth_traversal_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. WADM HS256 admin token works on /api/users
    let wadm_users_req = TestRequest::get()
        .uri("/api/users")
        .peer_addr(peer_addr())
        .insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", harness.admin_token),
        ))
        .to_request();
    let wadm_users_resp = test::call_service(&app, wadm_users_req).await;
    assert_eq!(wadm_users_resp.status(), StatusCode::OK);

    // 3. Bootstrap a Korgan Superadmin and login in header mode to get EdDSA JWT
    let admin_email = "eddsa-admin@example.com";
    let admin_pass = "SuperAdminPass123!";
    harness
        .runtime
        .state()
        .bootstrap_use_case
        .execute(admin_email, admin_pass)
        .await
        .expect("bootstrap superadmin");

    let login_req = TestRequest::post()
        .uri("/api/v1/auth/login")
        .peer_addr(peer_addr())
        .insert_header(("Origin", "http://localhost:5173"))
        .set_json(json!({ "email": admin_email, "password": admin_pass }))
        .to_request();
    let login_resp = test::call_service(&app, login_req).await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json: Value = test::read_body_json(login_resp).await;
    let superadmin_jwt = login_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();

    // Superadmin EdDSA JWT accepted on WADM /api/users
    let bridge_admin_req = TestRequest::get()
        .uri("/api/users")
        .peer_addr(peer_addr())
        .insert_header((header::AUTHORIZATION, format!("Bearer {superadmin_jwt}")))
        .to_request();
    let bridge_admin_resp = test::call_service(&app, bridge_admin_req).await;
    assert_eq!(bridge_admin_resp.status(), StatusCode::OK);

    // 4. Plain Korgan User maps to WADM Viewer (passes /api/auth/me, rejected 403 on /api/users)
    let user_email = "plain-user@example.com";
    let user_pass = "PlainUserPass123!";
    let mut plain_user = ::korgan::domain::entities::User::with_password(
        ::korgan::domain::value_objects::EmailAddress::parse(user_email).expect("valid email"),
        None,
        harness
            .runtime
            .state()
            .password_hasher
            .hash_password(
                &::korgan::domain::value_objects::RawPassword::new(user_pass).expect("pw"),
            )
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

    let user_login_req = TestRequest::post()
        .uri("/api/v1/auth/login")
        .peer_addr(peer_addr())
        .insert_header(("Origin", "http://localhost:5173"))
        .set_json(json!({ "email": user_email, "password": user_pass }))
        .to_request();
    let user_login_resp = test::call_service(&app, user_login_req).await;
    assert_eq!(user_login_resp.status(), StatusCode::OK);
    let user_login_json: Value = test::read_body_json(user_login_resp).await;
    let plain_jwt = user_login_json["access_token"]
        .as_str()
        .expect("user access_token")
        .to_owned();

    let me_req = TestRequest::get()
        .uri("/api/auth/me")
        .peer_addr(peer_addr())
        .insert_header((header::AUTHORIZATION, format!("Bearer {plain_jwt}")))
        .to_request();
    let me_resp = test::call_service(&app, me_req).await;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json: Value = test::read_body_json(me_resp).await;
    assert_eq!(me_json["role"], "viewer");

    let forbidden_req = TestRequest::get()
        .uri("/api/users")
        .peer_addr(peer_addr())
        .insert_header((header::AUTHORIZATION, format!("Bearer {plain_jwt}")))
        .to_request();
    let forbidden_resp = test::call_service(&app, forbidden_req).await;
    assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);

    // 5. Revoking Korgan session via /api/v1/auth/logout immediately invalidates bridged WADM access
    let logout_req = TestRequest::post()
        .uri("/api/v1/auth/logout")
        .peer_addr(peer_addr())
        .insert_header(("Origin", "http://localhost:5173"))
        .insert_header((header::AUTHORIZATION, format!("Bearer {superadmin_jwt}")))
        .to_request();
    let logout_resp = test::call_service(&app, logout_req).await;
    assert_eq!(logout_resp.status(), StatusCode::NO_CONTENT);

    let revoked_req = TestRequest::get()
        .uri("/api/users")
        .peer_addr(peer_addr())
        .insert_header((header::AUTHORIZATION, format!("Bearer {superadmin_jwt}")))
        .to_request();
    let revoked_resp = test::call_service(&app, revoked_req).await;
    assert_eq!(revoked_resp.status(), StatusCode::UNAUTHORIZED);

    // 6. WADM /api/health remains intact
    let wadm_health = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/health")
            .peer_addr(peer_addr())
            .to_request(),
    )
    .await;
    assert_eq!(wadm_health.status(), StatusCode::OK);

    harness.shutdown().await;
}

#[actix_web::test]
async fn self_registration_is_closed_unless_explicitly_enabled() {
    let mut harness = BridgeHarness::start().await;
    harness.bridge = harness.bridge.clone().with_registration_open(false);
    let app = init_test_app!(harness);

    let status = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/v1/auth/registration-status")
            .peer_addr(peer_addr())
            .to_request(),
    )
    .await;
    assert_eq!(status.status(), StatusCode::OK);
    let body: Value = test::read_body_json(status).await;
    assert_eq!(body["registration_open"], false);

    // The password-registration endpoint is refused, including path spellings that
    // would still reach the same Korgan handler.
    for uri in [
        "/api/v1/auth/register",
        "/api/v1/auth/register/",
        "/api/v1//auth/register",
        "/api/v1/auth/./register",
        "/api/v1/auth/%72egister",
    ] {
        let denied = test::call_service(
            &app,
            TestRequest::post()
                .uri(uri)
                .peer_addr(peer_addr())
                .insert_header(("Origin", "http://localhost:5173"))
                .set_json(json!({
                    "email": "newcomer@example.com",
                    "password": "StrongPassword123!",
                    "username": "newcomer"
                }))
                .to_request(),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "POST {uri}");
        assert_eq!(
            denied
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
        let body: Value = test::read_body_json(denied).await;
        assert!(
            body["detail"]
                .as_str()
                .is_some_and(|d| d.contains("disabled")),
            "unexpected body for {uri}: {body}"
        );
        // Same RFC 9457 shape Korgan itself emits, so clients parse it uniformly.
        assert_eq!(body["code"], "AUTH_FORBIDDEN", "{uri}");
        assert_eq!(body["status"], 403, "{uri}");
        assert!(
            body["instance"]
                .as_str()
                .is_some_and(|i| i.starts_with("urn:uuid:")),
            "{uri}: {body}"
        );
        assert!(body["timestamp"].is_string(), "{uri}: {body}");
    }

    // The caller's request id is echoed in `instance`.
    let req_id = uuid::Uuid::new_v4().to_string();
    let denied = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/register")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .insert_header(("X-Request-Id", req_id.as_str()))
            .set_json(json!({ "email": "echo@example.com", "password": "StrongPassword123!" }))
            .to_request(),
    )
    .await;
    let body: Value = test::read_body_json(denied).await;
    assert_eq!(body["instance"], format!("urn:uuid:{req_id}"));

    // Nothing was created: the refused applicant cannot sign in.
    let login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({ "email": "newcomer@example.com", "password": "StrongPassword123!" }))
            .to_request(),
    )
    .await;
    assert!(
        !login.status().is_success(),
        "refused applicant must not exist"
    );

    // Accounts created by an administrator (here: bootstrap) still sign in normally.
    harness
        .runtime
        .state()
        .bootstrap_use_case
        .execute("existing@example.com", "StrongPassword123!")
        .await
        .expect("create active user via bootstrap");
    let login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({ "email": "existing@example.com", "password": "StrongPassword123!" }))
            .to_request(),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);

    harness.shutdown().await;
}

#[actix_web::test]
async fn self_registration_works_and_is_reported_when_enabled() {
    let harness = BridgeHarness::start().await;
    let app = init_test_app!(harness);

    let status = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/v1/auth/registration-status")
            .peer_addr(peer_addr())
            .to_request(),
    )
    .await;
    let body: Value = test::read_body_json(status).await;
    assert_eq!(body["registration_open"], true);

    let created = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/register")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({
                "email": "welcome@example.com",
                "password": "StrongPassword123!",
                "username": "welcome"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    harness.shutdown().await;
}

#[actix_web::test]
async fn rfc9457_error_parity_and_payload_limit_413() {
    let harness = BridgeHarness::start().await;
    let app = init_test_app!(harness);

    // 404 ProblemDetails
    let not_found_resp = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/v1/does-not-exist")
            .peer_addr(peer_addr())
            .to_request(),
    )
    .await;
    assert_eq!(not_found_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        not_found_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );

    // 405 ProblemDetails + Allow
    let method_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/health")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .to_request(),
    )
    .await;
    assert_eq!(method_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        method_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    assert!(method_resp.headers().contains_key(header::ALLOW));

    // 422 ProblemDetails with instance matching X-Request-Id
    let req_id = uuid::Uuid::new_v4().to_string();
    let invalid_reg = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/register")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .insert_header(("X-Request-Id", req_id.as_str()))
            .set_json(json!({ "email": "bad-email", "password": "123" }))
            .to_request(),
    )
    .await;
    assert_eq!(invalid_reg.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        invalid_reg
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let err_json: Value = test::read_body_json(invalid_reg).await;
    assert_eq!(err_json["instance"], format!("urn:uuid:{req_id}"));

    // 413 Payload Too Large (> request_body_limit_bytes, bypassing Actix 256 KiB default)
    let limit = harness.bridge.body_limit_bytes();
    let oversized = vec![b'a'; limit + 16];
    let limit_resp = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/register")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .insert_header((header::CONTENT_TYPE, "application/json"))
            .set_payload(oversized)
            .to_request(),
    )
    .await;
    assert_eq!(limit_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        limit_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );

    harness.shutdown().await;
}

#[actix_web::test]
async fn host_access_cookie_bridge_and_wadm_token_non_fallback() {
    let harness = BridgeHarness::start().await;
    let app = init_test_app!(harness);

    let sa_email = "cookie-bridge-sa@example.com";
    let sa_pw = "SuperAdminPass123!";
    harness
        .runtime
        .state()
        .bootstrap_use_case
        .execute(sa_email, sa_pw)
        .await
        .expect("bootstrap superadmin");

    let user_email = "cookie-bridge-user@example.com";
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
        .expect("create user");

    // Obtain __Host-access_token cookies via web login + Bearer EdDSA JWT via CLI login
    let sa_web_login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .insert_header(("X-Client-Type", "web"))
            .set_json(json!({ "email": sa_email, "password": sa_pw }))
            .to_request(),
    )
    .await;
    assert_eq!(sa_web_login.status(), StatusCode::OK);
    let sa_cookies: Vec<String> = sa_web_login
        .headers()
        .get_all(header::SET_COOKIE)
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    let sa_access_cookie = sa_cookies
        .iter()
        .filter_map(|c| c.split(';').next())
        .find(|kv| kv.starts_with("__Host-access_token="))
        .expect("sa __Host-access_token")
        .to_owned();
    let sa_cookie_pair = sa_cookies
        .iter()
        .filter_map(|c| c.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    let sa_cli_login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .set_json(json!({ "email": sa_email, "password": sa_pw }))
            .to_request(),
    )
    .await;
    let sa_jwt = test::read_body_json::<Value, _>(sa_cli_login).await["access_token"]
        .as_str()
        .expect("sa access_token")
        .to_owned();

    let user_web_login = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/login")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .insert_header(("X-Client-Type", "web"))
            .set_json(json!({ "email": user_email, "password": user_pw }))
            .to_request(),
    )
    .await;
    assert_eq!(user_web_login.status(), StatusCode::OK);
    let user_access_cookie = user_web_login
        .headers()
        .get_all(header::SET_COOKIE)
        .filter_map(|v| v.to_str().ok())
        .filter_map(|c| c.split(';').next())
        .find(|kv| kv.starts_with("__Host-access_token="))
        .expect("user __Host-access_token")
        .to_owned();

    // 1. __Host-access_token cookie bridges Superadmin -> Admin and User -> Viewer on /api/*
    let sa_users = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/users")
            .peer_addr(peer_addr())
            .insert_header((header::COOKIE, sa_access_cookie.as_str()))
            .to_request(),
    )
    .await;
    assert_eq!(sa_users.status(), StatusCode::OK);

    let user_me = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/auth/me")
            .peer_addr(peer_addr())
            .insert_header((header::COOKIE, user_access_cookie.as_str()))
            .to_request(),
    )
    .await;
    assert_eq!(user_me.status(), StatusCode::OK);
    assert_eq!(
        test::read_body_json::<Value, _>(user_me).await["role"],
        "viewer"
    );

    let user_forbidden = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/users")
            .peer_addr(peer_addr())
            .insert_header((header::COOKIE, user_access_cookie.as_str()))
            .to_request(),
    )
    .await;
    assert_eq!(user_forbidden.status(), StatusCode::FORBIDDEN);

    // 2. wadm_token non-fallback invariants
    let eddsa_in_wadm_cookie = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/users")
            .peer_addr(peer_addr())
            .insert_header((header::COOKIE, format!("wadm_token={sa_jwt}")))
            .to_request(),
    )
    .await;
    assert_eq!(eddsa_in_wadm_cookie.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        test::read_body_json::<Value, _>(eddsa_in_wadm_cookie).await["error"],
        "Invalid token"
    );

    let bad_wadm_cookie_with_bearer = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/users")
            .peer_addr(peer_addr())
            .insert_header((header::COOKIE, "wadm_token=not.a.valid.jwt"))
            .insert_header((header::AUTHORIZATION, format!("Bearer {sa_jwt}")))
            .to_request(),
    )
    .await;
    assert_eq!(
        bad_wadm_cookie_with_bearer.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        test::read_body_json::<Value, _>(bad_wadm_cookie_with_bearer).await["error"],
        "Invalid token"
    );

    let token_hash = wadm::auth::hash_token(&harness.admin_token);
    harness
        .user_db
        .revoke_token(&token_hash, None, "admin", Utc::now().timestamp() + 3600)
        .expect("revoke wadm admin token");
    let revoked_wadm_cookie = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/users")
            .peer_addr(peer_addr())
            .insert_header((
                header::COOKIE,
                format!("wadm_token={}", harness.admin_token),
            ))
            .insert_header((header::AUTHORIZATION, format!("Bearer {sa_jwt}")))
            .to_request(),
    )
    .await;
    assert_eq!(revoked_wadm_cookie.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        test::read_body_json::<Value, _>(revoked_wadm_cookie).await["error"],
        "Token has been revoked"
    );

    // 3. Logout revokes __Host-access_token session immediately
    let logout = test::call_service(
        &app,
        TestRequest::post()
            .uri("/api/v1/auth/logout")
            .peer_addr(peer_addr())
            .insert_header(("Origin", "http://localhost:5173"))
            .insert_header(("X-Client-Type", "web"))
            .insert_header((header::COOKIE, sa_cookie_pair))
            .to_request(),
    )
    .await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);

    let after_logout = test::call_service(
        &app,
        TestRequest::get()
            .uri("/api/users")
            .peer_addr(peer_addr())
            .insert_header((header::COOKIE, sa_access_cookie))
            .to_request(),
    )
    .await;
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

    harness.shutdown().await;
}

#[actix_web::test]
async fn ws_terminal_eddsa_bridge_developer_mode_403_and_101() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let harness = BridgeHarness::start().await;
    let app_config = web::Data::new(Mutex::new(wadm::api::config::AppConfig::default()));

    let auth_store = web::Data::new(Mutex::new(None::<wadm::api::auth::AuthStore>));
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
    let cfg_data = app_config.clone();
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
            .app_data(cfg_data.clone())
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
    .bind(("127.0.0.1", 0))
    .expect("bind ws test server");

    let addr = server.addrs()[0];
    let srv = server.run();
    let srv_handle = srv.handle();
    let srv_task = tokio::spawn(srv);

    let http_client = reqwest::Client::new();
    let sa_email = "ws-sa@example.com";
    let sa_pw = "SuperAdminPass123!";
    harness
        .runtime
        .state()
        .bootstrap_use_case
        .execute(sa_email, sa_pw)
        .await
        .expect("bootstrap superadmin");

    let user_email = "ws-user@example.com";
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

    let sa_login: Value = http_client
        .post(format!("http://{addr}/api/v1/auth/login"))
        .header("Origin", "http://localhost:5173")
        .json(&json!({ "email": sa_email, "password": sa_pw }))
        .send()
        .await
        .expect("sa login")
        .json()
        .await
        .expect("sa json");
    let sa_jwt = sa_login["access_token"]
        .as_str()
        .expect("sa jwt")
        .to_owned();

    let user_login: Value = http_client
        .post(format!("http://{addr}/api/v1/auth/login"))
        .header("Origin", "http://localhost:5173")
        .json(&json!({ "email": user_email, "password": user_pw }))
        .send()
        .await
        .expect("user login")
        .json()
        .await
        .expect("user json");
    let user_jwt = user_login["access_token"]
        .as_str()
        .expect("user jwt")
        .to_owned();

    // 1. User -> 403; Superadmin with developer_mode=false -> 403
    let user_resp = http_client
        .get(format!("http://{addr}/api/terminal/ws"))
        .bearer_auth(&user_jwt)
        .send()
        .await
        .expect("user ws req");
    assert_eq!(user_resp.status().as_u16(), 403);

    let disabled_resp = http_client
        .get(format!("http://{addr}/api/terminal/ws"))
        .bearer_auth(&sa_jwt)
        .send()
        .await
        .expect("disabled ws req");
    assert_eq!(disabled_resp.status().as_u16(), 403);
    assert!(disabled_resp
        .text()
        .await
        .expect("body")
        .contains("Developer Mode is disabled"));

    // 2. Enable developer_mode -> 101 Switching Protocols via Bearer & __Host-access_token
    app_config.lock().expect("lock config").developer_mode = true;

    let mut bearer_ws_req = format!("ws://{addr}/api/terminal/ws")
        .into_client_request()
        .expect("ws req");
    bearer_ws_req.headers_mut().insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {sa_jwt}")).expect("auth hdr"),
    );
    let (mut ws_bearer, resp_bearer) = tokio_tungstenite::connect_async(bearer_ws_req)
        .await
        .expect("connect ws with Bearer");
    assert_eq!(resp_bearer.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    let _ = ws_bearer.close(None).await;

    let mut cookie_ws_req = format!("ws://{addr}/api/terminal/ws")
        .into_client_request()
        .expect("ws cookie req");
    cookie_ws_req.headers_mut().insert(
        http::header::COOKIE,
        http::HeaderValue::from_str(&format!("__Host-access_token={sa_jwt}")).expect("cookie hdr"),
    );
    let (mut ws_cookie, resp_cookie) = tokio_tungstenite::connect_async(cookie_ws_req)
        .await
        .expect("connect ws with __Host-access_token");
    assert_eq!(resp_cookie.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    let _ = ws_cookie.close(None).await;

    srv_handle.stop(true).await;
    let _ = srv_task.await;
    harness.shutdown().await;
}

#[actix_web::test]
async fn auth_middleware_rejects_percent_encoded_traversal_variants() {
    let auth_only_app = test::init_service(
        App::new()
            .wrap(Auth)
            .default_service(web::to(wadm::health_check)),
    )
    .await;

    for path in [
        "/api/v1/../users",
        "/api/v1/%2e%2e/users",
        "/api/v1/%2E%2E/users",
        "/api/v1/.%2e/users",
        "/api/v1/%2e./users",
        "/docs/%2e%2e/api/users",
        "/api/v1/%252e%252e/users",
        "/api/v1/%zz/users",
        "/api/v1/%00/users",
        "/api/v1//users",
    ] {
        let resp =
            test::call_service(&auth_only_app, TestRequest::get().uri(path).to_request()).await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "traversal path {path} must not bypass Auth middleware"
        );
    }
}

#[actix_web::test]
async fn docs_trailing_slash_reaches_korgan_and_never_hits_spa_fallback() {
    let harness = BridgeHarness::start().await;
    let app = init_test_app!(harness);

    let docs_slash = test::call_service(
        &app,
        TestRequest::get()
            .uri("/docs/")
            .peer_addr(peer_addr())
            .to_request(),
    )
    .await;
    assert_eq!(docs_slash.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        docs_slash
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json"),
        "/docs/ must hit Korgan 404 ProblemDetails, never SPA HTML"
    );

    let docs_exact = test::call_service(
        &app,
        TestRequest::get()
            .uri("/docs")
            .peer_addr(peer_addr())
            .to_request(),
    )
    .await;
    assert_eq!(docs_exact.status(), StatusCode::OK);
    let docs_ct = docs_exact
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(docs_ct.starts_with("text/html"), "ct={docs_ct}");

    let openapi = test::call_service(
        &app,
        TestRequest::get()
            .uri("/openapi.json")
            .peer_addr(peer_addr())
            .to_request(),
    )
    .await;
    assert_eq!(openapi.status(), StatusCode::OK);
    let openapi_ct = openapi
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        openapi_ct.starts_with("application/json"),
        "ct={openapi_ct}"
    );

    harness.shutdown().await;
}
