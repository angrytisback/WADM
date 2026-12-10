//! HTTP-level integration tests verifying WADM security hardening invariants:
//! - C1: Viewer blocked from `/api/files/{list,read,download}`; Korgan keys/DB denied even for Admin
//! - C2: `X-Forwarded-For` spoofing cannot bypass login rate limiting when `WADM_TRUST_PROXY` is unset
//! - C3: Legacy hardcoded `korgan` account purged only when default password matches
//! - C5: Default CORS fallback rejects public domains/IPs on ports 8168/5173 while allowing LAN/loopback/same-host
//! - B3: Viewer blocked from `/api/logs`, `/api/audit-logs`, `/api/system/{users,groups,cron,hosts}`
//! - B11: `/api/system/dns` degrades gracefully (200 OK) without `systemd-resolved`
//! - `DELETE /api/system/groups/{name}`: Admin-only; protected and malformed names rejected before `groupdel`

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::json;
use sysinfo::{Networks, System};
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::api::monitor::AppState;
use wadm::auth::{UserDatabase, UserRole};
use wadm::korgan::build_cors_from_env;
use wadm::middleware::Auth;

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

fn build_test_user_db(dir: &TempDir) -> Arc<UserDatabase> {
    let db = Arc::new(UserDatabase::new(dir.path().join("wadm_sec.db")).expect("create user db"));
    db.create_user("admin", "AdminPass123!", UserRole::Admin)
        .expect("seed admin");
    db.create_user("operator", "OperatorPass123!", UserRole::Operator)
        .expect("seed operator");
    db.create_user("viewer", "ViewerPass123!", UserRole::Viewer)
        .expect("seed viewer");
    db
}

fn build_app_state() -> web::Data<AppState> {
    let (metrics_sender, _) =
        tokio::sync::broadcast::channel::<wadm::api::monitor::SystemStats>(32);
    web::Data::new(AppState {
        sys: Mutex::new(System::new()),
        networks: Mutex::new(Networks::new()),
        metrics_sender,
    })
}

fn build_audit_logger(dir: &TempDir) -> Arc<wadm::audit::AuditLogger> {
    Arc::new(wadm::audit::AuditLogger::new(dir.path().join("wadm_audit.db")).expect("audit logger"))
}

#[actix_web::test]
async fn c1_viewer_blocked_from_files_and_sensitive_korgan_files_denied_for_admin() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir);
    let audit_logger = build_audit_logger(&dir);

    let normal_file = dir.path().join("hello.txt");
    std::fs::write(&normal_file, "safe content").expect("write normal file");

    let sensitive_files = [
        dir.path().join(".korgan_ed25519.pem"),
        dir.path().join(".korgan_aes_master_key"),
        dir.path().join("korgan.db"),
        dir.path().join(".wadm_jwt_secret"),
    ];
    for path in &sensitive_files {
        std::fs::write(path, "top-secret-material").expect("write sensitive file");
    }

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .app_data(web::Data::new(
                wadm::drivers::DriverRegistry::detect_and_init(),
            ))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let viewer_token = mint_wadm_token("viewer", UserRole::Viewer);
    let admin_token = mint_wadm_token("admin", UserRole::Admin);

    // Viewer MUST receive 403 Forbidden on list, read, and download
    for uri in [
        format!("/api/files/list?path={}", dir.path().display()),
        format!("/api/files/read?path={}", normal_file.display()),
        format!("/api/files/download?path={}", normal_file.display()),
    ] {
        let req = TestRequest::get()
            .uri(&uri)
            .insert_header((header::AUTHORIZATION, format!("Bearer {viewer_token}")))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Viewer must be forbidden on {uri}"
        );
    }

    // Admin can list directory and read normal file
    let list_req = TestRequest::get()
        .uri(&format!("/api/files/list?path={}", dir.path().display()))
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin_token}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, list_req).await.status(),
        StatusCode::OK
    );

    let read_ok_req = TestRequest::get()
        .uri(&format!("/api/files/read?path={}", normal_file.display()))
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin_token}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, read_ok_req).await.status(),
        StatusCode::OK
    );

    // Even Admin MUST be denied reading or downloading Korgan/WADM key & DB files
    for path in &sensitive_files {
        for endpoint in ["/api/files/read", "/api/files/download"] {
            let uri = format!("{endpoint}?path={}", path.display());
            let req = TestRequest::get()
                .uri(&uri)
                .insert_header((header::AUTHORIZATION, format!("Bearer {admin_token}")))
                .to_request();
            let resp = test::call_service(&app, req).await;
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "Sensitive file must be blocked for Admin on {uri}"
            );
        }
    }
}

#[actix_web::test]
async fn c2_xff_spoofing_cannot_bypass_login_rate_limit() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir);
    let audit_logger = build_audit_logger(&dir);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(Mutex::new(
                None::<wadm::api::auth::AuthStore>,
            )))
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    // Use a dedicated TEST-NET-2 peer IP so this test does not collide with other tests.
    let peer: SocketAddr = "198.51.100.42:50000".parse().expect("valid socket addr");

    for attempt in 1..=6u8 {
        let spoofed_xff = format!("203.0.113.{attempt}");
        let req = TestRequest::post()
            .uri("/api/auth/login")
            .peer_addr(peer)
            .insert_header(("X-Forwarded-For", spoofed_xff))
            .set_json(json!({
                "username": "operator",
                "password": "WrongPassword!"
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        if attempt <= 5 {
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "attempt {attempt} should fail with 401"
            );
        } else {
            assert_eq!(
                resp.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "6th attempt must be rate-limited with 429 despite rotating X-Forwarded-For"
            );
        }
    }
}

#[actix_web::test]
async fn setup_stays_closed_when_auth_store_is_missing_but_an_admin_exists() {
    // Deleting or corrupting wadm-auth.json must not turn the unauthenticated setup
    // wizard back on while the user database still has an administrator.
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir); // seeds an Admin
    let audit_logger = build_audit_logger(&dir);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(Mutex::new(
                None::<wadm::api::auth::AuthStore>,
            )))
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let init = TestRequest::post()
        .uri("/api/auth/setup/init")
        .insert_header(("X-Setup-Token", wadm::api::auth::setup_token()))
        .to_request();
    assert_eq!(
        test::call_service(&app, init).await.status(),
        StatusCode::CONFLICT
    );

    let confirm = TestRequest::post()
        .uri("/api/auth/setup/confirm")
        .insert_header(("X-Setup-Token", wadm::api::auth::setup_token()))
        .set_json(
            json!({"password": "Attacker-Pass-1!", "secret": "JBSWY3DPEHPK3PXP", "code": "000000"}),
        )
        .to_request();
    assert_eq!(
        test::call_service(&app, confirm).await.status(),
        StatusCode::CONFLICT
    );
}

#[actix_web::test]
async fn setup_still_works_on_a_genuinely_fresh_install() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = Arc::new(UserDatabase::new(dir.path().join("fresh.db")).expect("user db"));
    let audit_logger = build_audit_logger(&dir);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(Mutex::new(
                None::<wadm::api::auth::AuthStore>,
            )))
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let init = TestRequest::post()
        .uri("/api/auth/setup/init")
        .insert_header(("X-Setup-Token", wadm::api::auth::setup_token()))
        .to_request();
    assert_eq!(
        test::call_service(&app, init).await.status(),
        StatusCode::OK
    );
}

#[actix_web::test]
async fn setup_requires_the_setup_token_and_rate_limits_guessing() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = Arc::new(UserDatabase::new(dir.path().join("fresh2.db")).expect("user db"));
    let audit_logger = build_audit_logger(&dir);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(Mutex::new(
                None::<wadm::api::auth::AuthStore>,
            )))
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;
    // Dedicated TEST-NET-3 peer so the failure counters do not leak into other tests.
    let peer: SocketAddr = "203.0.113.77:50000".parse().expect("valid socket addr");

    // No header at all.
    let missing = TestRequest::post()
        .uri("/api/auth/setup/init")
        .peer_addr(peer)
        .to_request();
    assert_eq!(
        test::call_service(&app, missing).await.status(),
        StatusCode::FORBIDDEN
    );

    // Wrong tokens are rejected and eventually rate limited (the first failure above
    // already counted).
    let mut statuses = Vec::new();
    for i in 0..6 {
        let wrong = TestRequest::post()
            .uri("/api/auth/setup/init")
            .peer_addr(peer)
            .insert_header(("X-Setup-Token", format!("guess-{i}")))
            .to_request();
        statuses.push(test::call_service(&app, wrong).await.status());
    }
    assert_eq!(statuses[0], StatusCode::FORBIDDEN);
    assert_eq!(
        *statuses.last().unwrap(),
        StatusCode::TOO_MANY_REQUESTS,
        "token guessing must be rate limited, got {statuses:?}"
    );

    // Even the right token cannot be used from a peer that is currently locked out.
    let locked = TestRequest::post()
        .uri("/api/auth/setup/init")
        .peer_addr(peer)
        .insert_header(("X-Setup-Token", wadm::api::auth::setup_token()))
        .to_request();
    assert_eq!(
        test::call_service(&app, locked).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // A different client with the right token gets through.
    let other: SocketAddr = "203.0.113.78:50000".parse().expect("valid socket addr");
    let ok = TestRequest::post()
        .uri("/api/auth/setup/init")
        .peer_addr(other)
        .insert_header(("X-Setup-Token", wadm::api::auth::setup_token()))
        .to_request();
    assert_eq!(test::call_service(&app, ok).await.status(), StatusCode::OK);
}

#[test]
fn c3_legacy_default_korgan_account_purged_only_when_known_password_matches() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("wadm_purge.db");

    // 1. Seed legacy default account with known hardcoded password, then re-open DB
    //    (UserDatabase::new executes the startup purge automatically).
    {
        let db = UserDatabase::new(db_path.clone()).expect("user db");
        db.create_user("korgan", "KorganPassword123!", UserRole::Operator)
            .expect("seed legacy korgan");
        assert!(db
            .list_users()
            .expect("list users")
            .iter()
            .any(|u| u.username == "korgan"));
    }
    {
        let reopened = UserDatabase::new(db_path.clone()).expect("reopen user db");
        assert!(
            !reopened
                .list_users()
                .expect("list users after purge")
                .iter()
                .any(|u| u.username == "korgan"),
            "legacy korgan account with default password must be purged on startup"
        );
    }

    // 2. Seed korgan with a rotated custom password -> MUST NOT be purged on startup.
    {
        let db = UserDatabase::new(db_path.clone()).expect("user db");
        db.create_user("korgan", "RotatedCustomSecret!2026", UserRole::Operator)
            .expect("seed rotated korgan");
    }
    {
        let reopened = UserDatabase::new(db_path).expect("reopen user db");
        assert!(
            reopened
                .list_users()
                .expect("list users after rotated reopen")
                .iter()
                .any(|u| u.username == "korgan"),
            "korgan account with rotated password must be preserved on startup"
        );
    }
}

#[actix_web::test]
async fn c5_cors_rejects_public_origins_on_wadm_ports_and_allows_lan_and_same_host() {
    let app = test::init_service(
        App::new()
            .wrap(build_cors_from_env(None, None, None))
            .route("/ping", web::get().to(|| async { "pong" })),
    )
    .await;

    // Public attacker origins on WADM/Vite ports MUST NOT receive Access-Control-Allow-Origin
    for evil_origin in [
        "https://evil.com:8168",
        "http://attacker.org:5173",
        "http://8.8.8.8:8168",
        "https://localhost.evil.com:8168",
    ] {
        let req = TestRequest::get()
            .uri("/ping")
            .insert_header((header::HOST, "localhost:8168"))
            .insert_header((header::ORIGIN, evil_origin))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "public origin {evil_origin} must be rejected by default CORS fallback"
        );
    }

    // Loopback, LAN/private IP, and .local origins on WADM ports MUST be allowed
    for allowed_origin in [
        "http://localhost:8168",
        "http://192.168.1.50:8168",
        "https://mybox.local:8168",
        "http://10.0.0.12:5173",
    ] {
        let req = TestRequest::get()
            .uri("/ping")
            .insert_header((header::HOST, "localhost:8168"))
            .insert_header((header::ORIGIN, allowed_origin))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some(allowed_origin),
            "trusted origin {allowed_origin} must be allowed"
        );
    }

    // Same-host public origin matching Host header on port 8168 MUST be allowed
    let same_host_req = TestRequest::get()
        .uri("/ping")
        .insert_header((header::HOST, "panel.example.com:8168"))
        .insert_header((header::ORIGIN, "https://panel.example.com:8168"))
        .to_request();
    let same_host_resp = test::call_service(&app, same_host_req).await;
    assert_eq!(
        same_host_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://panel.example.com:8168"),
        "same-host origin matching Host header must be allowed"
    );
}

#[actix_web::test]
async fn b3_viewer_blocked_from_sensitive_info_endpoints_operator_allowed() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir);
    let audit_logger = build_audit_logger(&dir);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .app_data(build_app_state())
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let viewer_token = mint_wadm_token("viewer", UserRole::Viewer);
    let operator_token = mint_wadm_token("operator", UserRole::Operator);

    for path in [
        "/api/logs",
        "/api/audit-logs",
        "/api/system/users",
        "/api/system/groups",
        "/api/system/cron",
        "/api/system/hosts",
        "/api/processes",
    ] {
        let req = TestRequest::get()
            .uri(path)
            .insert_header((header::AUTHORIZATION, format!("Bearer {viewer_token}")))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Viewer must receive 403 on {path}"
        );
    }

    for path in ["/api/logs", "/api/audit-logs", "/api/processes"] {
        let req = TestRequest::get()
            .uri(path)
            .insert_header((header::AUTHORIZATION, format!("Bearer {operator_token}")))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "Operator must receive 200 on {path}"
        );
    }
}

#[actix_web::test]
async fn b11_dns_info_degrades_gracefully_without_500() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir);
    let audit_logger = build_audit_logger(&dir);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .app_data(build_app_state())
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let operator_token = mint_wadm_token("operator", UserRole::Operator);
    let req = TestRequest::get()
        .uri("/api/system/dns")
        .insert_header((header::AUTHORIZATION, format!("Bearer {operator_token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "/api/system/dns must never return 500 on hosts without systemd-resolved"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        body.get("stats")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()),
        "response must contain non-empty stats string"
    );
}

#[actix_web::test]
async fn c4_cluster_privileged_endpoints_enforce_admin_and_operator_roles() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir);
    let audit_logger = build_audit_logger(&dir);
    let cluster_db =
        Arc::new(wadm::cluster::ClusterDatabase::new(dir.path().join("cluster.db")).expect("db"));
    let cluster_manager = wadm::cluster::ClusterManager::new(cluster_db.clone());

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .app_data(web::Data::new(cluster_db))
            .app_data(web::Data::new(cluster_manager))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let viewer_token = mint_wadm_token("viewer", UserRole::Viewer);
    let operator_token = mint_wadm_token("operator", UserRole::Operator);
    let admin_token = mint_wadm_token("admin", UserRole::Admin);

    // Admin-only cluster endpoints must reject both Viewer and Operator with 403
    for token in [&viewer_token, &operator_token] {
        let gen_req = TestRequest::post()
            .uri("/api/cluster/nodes/generate-token")
            .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
            .set_json(json!({ "name": "worker-1" }))
            .to_request();
        assert_eq!(
            test::call_service(&app, gen_req).await.status(),
            StatusCode::FORBIDDEN
        );

        let del_req = TestRequest::delete()
            .uri("/api/cluster/nodes/node-1")
            .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
            .to_request();
        assert_eq!(
            test::call_service(&app, del_req).await.status(),
            StatusCode::FORBIDDEN
        );

        let job_req = TestRequest::post()
            .uri("/api/cluster/nodes/node-1/jobs")
            .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
            .set_json(json!({ "cmd": "uptime", "description": "test" }))
            .to_request();
        assert_eq!(
            test::call_service(&app, job_req).await.status(),
            StatusCode::FORBIDDEN
        );

        let cmd_req = TestRequest::post()
            .uri("/api/cluster/nodes/node-1/command")
            .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
            .set_json(json!({ "cmd": "id" }))
            .to_request();
        assert_eq!(
            test::call_service(&app, cmd_req).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    // Operator+ service action on cluster node must reject Viewer with 403
    let svc_req = TestRequest::post()
        .uri("/api/cluster/nodes/node-1/services/nginx")
        .insert_header((header::AUTHORIZATION, format!("Bearer {viewer_token}")))
        .set_json(json!({ "action": "restart" }))
        .to_request();
    assert_eq!(
        test::call_service(&app, svc_req).await.status(),
        StatusCode::FORBIDDEN
    );

    // Admin can generate a join token
    let admin_gen = TestRequest::post()
        .uri("/api/cluster/nodes/generate-token")
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin_token}")))
        .set_json(json!({ "name": "worker-1" }))
        .to_request();
    assert_eq!(
        test::call_service(&app, admin_gen).await.status(),
        StatusCode::OK
    );
}

#[actix_web::test]
async fn c4_db_data_and_backup_endpoints_and_service_logs_reject_viewer() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir);
    let audit_logger = build_audit_logger(&dir);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .app_data(web::Data::new(
                wadm::drivers::DriverRegistry::detect_and_init(),
            ))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let viewer_token = mint_wadm_token("viewer", UserRole::Viewer);

    for get_uri in [
        "/api/db/postgres/mydb/tables",
        "/api/db/postgres/mydb/users/data",
        "/api/db/postgres/mydb/backups",
        "/api/db/postgres/mydb/backups/dump.sql/download",
        "/api/services/sshd/logs",
    ] {
        let req = TestRequest::get()
            .uri(get_uri)
            .insert_header((header::AUTHORIZATION, format!("Bearer {viewer_token}")))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Viewer must receive 403 on {get_uri}"
        );
    }

    let query_req = TestRequest::post()
        .uri("/api/db/postgres/mydb/query")
        .insert_header((header::AUTHORIZATION, format!("Bearer {viewer_token}")))
        .set_json(json!({ "query": "SELECT 1" }))
        .to_request();
    assert_eq!(
        test::call_service(&app, query_req).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[actix_web::test]
async fn system_group_delete_enforces_role_name_and_protected_group_guards() {
    // Every case below must be rejected by a guard that runs *before* `groupdel`,
    // so this test never touches the host's real groups.
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir);
    let audit_logger = build_audit_logger(&dir);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .app_data(web::Data::new(
                wadm::drivers::DriverRegistry::detect_and_init(),
            ))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let delete = |uri: &str, token: Option<&str>| {
        let mut req = TestRequest::delete().uri(uri);
        if let Some(t) = token {
            req = req.insert_header((header::AUTHORIZATION, format!("Bearer {t}")));
        }
        req.to_request()
    };

    // Unauthenticated, Viewer and Operator are all rejected before any group logic runs.
    let resp = test::call_service(&app, delete("/api/system/groups/e2e_custom_grp", None)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    for (name, role) in [
        ("viewer", UserRole::Viewer),
        ("operator", UserRole::Operator),
    ] {
        let token = mint_wadm_token(name, role);
        let resp = test::call_service(
            &app,
            delete("/api/system/groups/e2e_custom_grp", Some(&token)),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{name} must not delete system groups"
        );
    }

    let admin_token = mint_wadm_token("admin", UserRole::Admin);

    // Protected groups are refused with 400 and a message naming the group.
    for protected in ["root", "sudo", "wheel", "docker", "shadow", "%20docker%20"] {
        let uri = format!("/api/system/groups/{protected}");
        let resp = test::call_service(&app, delete(&uri, Some(&admin_token))).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "protected group {protected} must be refused"
        );
        let body: serde_json::Value = test::read_body_json(resp).await;
        let msg = body["error"].as_str().unwrap_or_default();
        assert!(
            msg.contains("protected"),
            "error for {protected} must explain the protection, got: {msg}"
        );
    }

    // Malformed names never reach `groupdel`.
    let too_long = "a".repeat(33);
    for bad in [
        "-leading_hyphen",
        "has.dot",
        "semi%3Bcolon",
        "with%20space",
        too_long.as_str(),
    ] {
        let uri = format!("/api/system/groups/{bad}");
        let resp = test::call_service(&app, delete(&uri, Some(&admin_token))).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "invalid group name {bad} must be rejected"
        );
        let body: serde_json::Value = test::read_body_json(resp).await;
        let msg = body["error"].as_str().unwrap_or_default();
        assert!(
            msg.contains("Invalid group name"),
            "error for {bad} must be a name-validation error, got: {msg}"
        );
    }
}

#[actix_web::test]
async fn credential_stores_are_denied_through_the_file_api_for_every_role() {
    let dir = TempDir::new().expect("tempdir");
    let user_db = build_test_user_db(&dir);
    let audit_logger = build_audit_logger(&dir);

    let aws_dir = dir.path().join(".aws");
    std::fs::create_dir_all(&aws_dir).expect("create .aws");
    let credentials = aws_dir.join("credentials");
    std::fs::write(&credentials, "aws_secret_access_key = hunter2").expect("write credentials");
    let history = dir.path().join(".bash_history");
    std::fs::write(&history, "mysql -pSECRET").expect("write history");
    let ordinary = dir.path().join("notes.txt");
    std::fs::write(&ordinary, "plain notes").expect("write notes");

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit_logger))
            .app_data(web::Data::new(
                wadm::drivers::DriverRegistry::detect_and_init(),
            ))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    for (name, role) in [("operator", UserRole::Operator), ("admin", UserRole::Admin)] {
        let token = mint_wadm_token(name, role);
        for secret in [&credentials, &history] {
            for endpoint in ["read", "download"] {
                let uri = format!("/api/files/{endpoint}?path={}", secret.display());
                let req = TestRequest::get()
                    .uri(&uri)
                    .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
                    .to_request();
                let resp = test::call_service(&app, req).await;
                assert_eq!(
                    resp.status(),
                    StatusCode::BAD_REQUEST,
                    "{name} must not {endpoint} {}",
                    secret.display()
                );
            }
        }
        let req = TestRequest::get()
            .uri(&format!("/api/files/read?path={}", ordinary.display()))
            .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
            .to_request();
        assert_eq!(
            test::call_service(&app, req).await.status(),
            StatusCode::OK,
            "{name} can still read ordinary files"
        );
    }
}

#[actix_web::test]
async fn b2_metrics_blocks_external_peer_and_allows_loopback() {
    let _ = ::korgan::telemetry::init_prometheus();
    let dir = TempDir::new().expect("tempdir");
    let runtime = wadm::korgan::KorganRuntime::start_with_data_dir(dir.path().to_path_buf())
        .await
        .expect("start korgan runtime");
    let bridge = wadm::korgan::KorganBridge::new(&runtime.state()).expect("build bridge");

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(bridge))
            .configure(wadm::korgan::bridge::configure_routes),
    )
    .await;

    let external_peer: SocketAddr = "203.0.113.10:44444".parse().expect("external ip");
    let ext_req = TestRequest::get()
        .uri("/metrics")
        .peer_addr(external_peer)
        .to_request();
    assert_eq!(
        test::call_service(&app, ext_req).await.status(),
        StatusCode::FORBIDDEN,
        "/metrics must reject non-loopback peers with 403"
    );

    let loopback_peer: SocketAddr = "127.0.0.1:44444".parse().expect("loopback ip");
    let local_req = TestRequest::get()
        .uri("/metrics")
        .peer_addr(loopback_peer)
        .to_request();
    assert_eq!(
        test::call_service(&app, local_req).await.status(),
        StatusCode::OK,
        "/metrics must allow loopback peers"
    );

    runtime.shutdown().await;
}
