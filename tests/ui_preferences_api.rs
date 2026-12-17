use std::sync::{Arc, Mutex};

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::{json, Value};
use sysinfo::{Networks, System};
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::api::ui::UiPreferencesDatabase;
use wadm::auth::UserRole;
use wadm::middleware::Auth;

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

macro_rules! app {
    ($db:expr) => {{
        let (tx, _) = tokio::sync::broadcast::channel::<wadm::api::monitor::SystemStats>(4);
        test::init_service(
            App::new()
                .app_data(web::Data::new(wadm::api::monitor::AppState {
                    sys: Mutex::new(System::new()),
                    networks: Mutex::new(Networks::new()),
                    metrics_sender: tx,
                }))
                .app_data(web::Data::new($db.clone()))
                .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
        )
        .await
    }};
}

fn req(method: &str, user: Option<(&str, UserRole)>, body: Option<Value>) -> actix_http::Request {
    let mut r = match method {
        "GET" => TestRequest::get(),
        "PUT" => TestRequest::put(),
        _ => TestRequest::delete(),
    }
    .uri("/api/ui/preferences");
    if let Some((name, role)) = user {
        r = r.insert_header((
            header::AUTHORIZATION,
            format!("Bearer {}", mint(name, role)),
        ));
    }
    if let Some(b) = body {
        r = r.set_json(b);
    }
    r.to_request()
}

fn open_db() -> (TempDir, Arc<UiPreferencesDatabase>) {
    let dir = TempDir::new().unwrap();
    let db = Arc::new(UiPreferencesDatabase::new(dir.path().join("wadm.db")).unwrap());
    (dir, db)
}

#[actix_web::test]
async fn unauthenticated_requests_get_401() {
    let (_dir, db) = open_db();
    let app = app!(db);
    for method in ["GET", "PUT", "DELETE"] {
        let body = (method == "PUT").then(|| json!({}));
        let resp = test::call_service(&app, req(method, None, body)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method}");
    }
}

#[actix_web::test]
async fn every_role_can_round_trip_its_own_layout() {
    let (_dir, db) = open_db();
    let app = app!(db);
    for (name, role) in [
        ("v", UserRole::Viewer),
        ("o", UserRole::Operator),
        ("a", UserRole::Admin),
    ] {
        let user = Some((name, role));
        let resp = test::call_service(&app, req("GET", user, None)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(body["layout"], Value::Null, "{name} starts with no layout");

        let layout = json!({
            "sidebar_order": ["dashboard", "docker"],
            "pinned_ids": ["docker"],
            "hidden_nav_ids": [],
            "dashboard_widgets": ["system-load"],
            "hidden_widget_ids": []
        });
        let resp = test::call_service(&app, req("PUT", user, Some(layout))).await;
        assert_eq!(resp.status(), StatusCode::OK, "{name} PUT");

        let resp = test::call_service(&app, req("GET", user, None)).await;
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(body["layout"]["pinned_ids"], json!(["docker"]));
        assert_eq!(
            body["layout"]["sidebar_order"],
            json!(["dashboard", "docker"])
        );

        let resp = test::call_service(&app, req("DELETE", user, None)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = test::call_service(&app, req("GET", user, None)).await;
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(body["layout"], Value::Null, "{name} reset");
    }
}

#[actix_web::test]
async fn layouts_are_isolated_per_user() {
    let (_dir, db) = open_db();
    let app = app!(db);
    let alice = Some(("alice", UserRole::Admin));
    let bob = Some(("bob", UserRole::Viewer));
    let resp = test::call_service(
        &app,
        req("PUT", alice, Some(json!({ "pinned_ids": ["firewall"] }))),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = test::call_service(&app, req("GET", bob, None)).await;
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["layout"], Value::Null);

    // Bob deleting his (empty) layout must not touch Alice's.
    test::call_service(&app, req("DELETE", bob, None)).await;
    let resp = test::call_service(&app, req("GET", alice, None)).await;
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["layout"]["pinned_ids"], json!(["firewall"]));
}

#[actix_web::test]
async fn invalid_and_oversized_payloads_are_rejected() {
    let (_dir, db) = open_db();
    let app = app!(db);
    let user = Some(("u", UserRole::Operator));

    let resp = test::call_service(
        &app,
        req("PUT", user, Some(json!({ "pinned_ids": ["bad id/../x"] }))),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp =
        test::call_service(&app, req("PUT", user, Some(json!({ "unknown_field": 1 })))).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let groups: Vec<Value> = (0..128)
        .map(|g| {
            let items: Vec<String> = (0..128)
                .map(|i| format!("{}-{i}", "x".repeat(40)))
                .collect();
            json!({ "id": format!("g{g}"), "items": items })
        })
        .collect();
    let resp = test::call_service(
        &app,
        req("PUT", user, Some(json!({ "sidebar_groups": groups }))),
    )
    .await;
    assert!(
        resp.status() == StatusCode::PAYLOAD_TOO_LARGE || resp.status() == StatusCode::BAD_REQUEST,
        "oversized payload must be rejected, got {}",
        resp.status()
    );

    let resp = test::call_service(&app, req("GET", user, None)).await;
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["layout"], Value::Null, "rejected PUTs store nothing");
}
