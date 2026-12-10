//! `WADM_FILE_ROOTS` confines Operators to the configured directories while Admins
//! stay unrestricted. The roots are read once per process, so this lives in its own
//! integration test binary and sets the variable before anything touches the file API.

use std::sync::Arc;

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::json;
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::auth::{UserDatabase, UserRole};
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

#[actix_web::test]
async fn operator_is_confined_to_file_roots_and_admin_is_not() {
    let state = TempDir::new().expect("state dir");
    let allowed = TempDir::new().expect("allowed root");
    let elsewhere = TempDir::new().expect("outside root");

    // This binary holds a single test and nothing reads the file roots before this line.
    std::env::set_var("WADM_FILE_ROOTS", allowed.path());

    let user_db = Arc::new(UserDatabase::new(state.path().join("wadm.db")).expect("user db"));
    user_db
        .create_user("operator", "OperatorPass123!", UserRole::Operator)
        .expect("seed operator");
    user_db
        .create_user("admin", "AdminPass123!", UserRole::Admin)
        .expect("seed admin");
    let audit = Arc::new(
        wadm::audit::AuditLogger::new(state.path().join("wadm_audit.db")).expect("audit logger"),
    );

    let inside = allowed.path().join("in.txt");
    let outside = elsewhere.path().join("out.txt");
    std::fs::write(&inside, "inside").expect("write inside");
    std::fs::write(&outside, "outside").expect("write outside");

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(user_db))
            .app_data(web::Data::new(audit))
            .app_data(web::Data::new(
                wadm::drivers::DriverRegistry::detect_and_init(),
            ))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let operator = mint_wadm_token("operator", UserRole::Operator);
    let admin = mint_wadm_token("admin", UserRole::Admin);

    let get = |uri: String, token: &str| {
        TestRequest::get()
            .uri(&uri)
            .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
            .to_request()
    };
    let write = |path: &std::path::Path, token: &str| {
        TestRequest::post()
            .uri("/api/files/write")
            .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
            .set_json(json!({ "path": path.display().to_string(), "content": "x" }))
            .to_request()
    };

    // Operator: allowed inside the root, refused everywhere else, for every verb.
    for (verb, expected_inside) in [("read", StatusCode::OK), ("download", StatusCode::OK)] {
        let resp = test::call_service(
            &app,
            get(
                format!("/api/files/{verb}?path={}", inside.display()),
                &operator,
            ),
        )
        .await;
        assert_eq!(
            resp.status(),
            expected_inside,
            "operator {verb} inside root"
        );

        let resp = test::call_service(
            &app,
            get(
                format!("/api/files/{verb}?path={}", outside.display()),
                &operator,
            ),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "operator {verb} outside root must be refused"
        );
    }
    let resp = test::call_service(
        &app,
        get(
            format!("/api/files/list?path={}", elsewhere.path().display()),
            &operator,
        ),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "operator list outside root"
    );
    let resp = test::call_service(&app, write(&allowed.path().join("new.txt"), &operator)).await;
    assert_eq!(resp.status(), StatusCode::OK, "operator write inside root");
    let resp = test::call_service(&app, write(&elsewhere.path().join("new.txt"), &operator)).await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "operator write outside root"
    );
    assert!(!elsewhere.path().join("new.txt").exists());

    // Admin is not confined.
    let resp = test::call_service(
        &app,
        get(
            format!("/api/files/read?path={}", outside.display()),
            &admin,
        ),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "admin reads outside the root"
    );
}
