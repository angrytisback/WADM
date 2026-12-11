//! `POST /api/apps/mailserver/update-stack` adds the DKIM config volume to an
//! already installed mail stack. Own binary: it points `WADM_DATA_DIR` at a temp dir.

use std::sync::Arc;

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::Value;
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::audit::AuditLogger;
use wadm::auth::UserRole;
use wadm::jobs::{JobDatabase, JobManager};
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

/// What an older WADM wrote for the mail stack: no config volume.
const OLD_COMPOSE: &str = "version: '3.8'
services:
  mailserver:
    image: ghcr.io/docker-mailserver/docker-mailserver:latest
    container_name: mailserver
    volumes:
      - maildata:/var/mail
      - mailstate:/var/mail-state
      - maillogs:/var/log/mail
      - /etc/localtime:/etc/localtime:ro
volumes:
  maildata:
  mailstate:
  maillogs:
";

#[actix_web::test]
async fn update_stack_is_admin_only_adds_the_volume_and_is_idempotent() {
    let dir = TempDir::new().unwrap();
    // This binary holds a single test; nothing reads the apps dir before this line.
    std::env::set_var("WADM_DATA_DIR", dir.path());
    let stack = dir.path().join("apps/mailserver");
    std::fs::create_dir_all(&stack).unwrap();
    let compose = stack.join("docker-compose.yml");

    let audit = Arc::new(AuditLogger::new(dir.path().join("audit.db")).unwrap());
    let jobs = JobManager::new(Arc::new(
        JobDatabase::new(dir.path().join("jobs.db")).unwrap(),
    ));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(audit))
            .app_data(web::Data::new(jobs))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;
    let post = |role: UserRole| {
        TestRequest::post()
            .uri("/api/apps/mailserver/update-stack")
            .insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", mint("alice", role)),
            ))
            .to_request()
    };

    // Not installed yet.
    let r = test::call_service(&app, post(UserRole::Admin)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    std::fs::write(&compose, OLD_COMPOSE).unwrap();

    // Operators may not touch the stack.
    let r = test::call_service(&app, post(UserRole::Operator)).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        std::fs::read_to_string(&compose).unwrap(),
        OLD_COMPOSE,
        "403 must not change the file"
    );

    // Admin: the volume is added and declared, and a job is queued.
    let r = test::call_service(&app, post(UserRole::Admin)).await;
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let body: Value = test::read_body_json(r).await;
    assert!(
        body["job_id"].as_str().is_some_and(|j| !j.is_empty()),
        "{body}"
    );
    let updated = std::fs::read_to_string(&compose).unwrap();
    assert!(
        updated.contains("      - maildconfig:/tmp/docker-mailserver\n"),
        "{updated}"
    );
    assert!(
        updated.contains("\nvolumes:\n  maildconfig:\n"),
        "{updated}"
    );
    assert!(
        updated.contains("maillogs:/var/log/mail"),
        "existing volumes untouched"
    );
    assert!(
        updated.contains("docker-mailserver:latest"),
        "the image is not changed on a running stack"
    );

    // Running it again changes nothing and queues nothing.
    let r = test::call_service(&app, post(UserRole::Admin)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = test::read_body_json(r).await;
    assert_eq!(body["status"], "up_to_date");
    assert_eq!(std::fs::read_to_string(&compose).unwrap(), updated);
    assert_eq!(
        updated
            .matches("maildconfig:/tmp/docker-mailserver")
            .count(),
        1
    );

    // A compose file we do not recognise is refused rather than guessed at.
    std::fs::write(&compose, "services:\n  other: {}\n").unwrap();
    let r = test::call_service(&app, post(UserRole::Admin)).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_eq!(
        std::fs::read_to_string(&compose).unwrap(),
        "services:\n  other: {}\n"
    );
}
