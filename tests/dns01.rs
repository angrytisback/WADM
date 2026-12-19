#[path = "support/cloudflare_mock.rs"]
mod cloudflare_mock;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::Utc;
use cloudflare_mock::{CloudflareMock, MockConfig};
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::{json, Value};
use sysinfo::{Networks, System};
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::audit::AuditLogger;
use wadm::auth::UserRole;
use wadm::dns::cloudflare::CloudflareProvider;
use wadm::dns::credentials::CredentialCipher;
use wadm::dns::db::DnsDatabase;
use wadm::dns::service::{DnsService, DnsServiceOptions};
use wadm::jobs::{JobDatabase, JobManager};
use wadm::middleware::Auth;
use wadm::ssl::dns01::{challenge_record_name, cleanup, present, run_with_cleanup};
use wadm::ssl::renewal::{renewal_request, RenewalRequest};
use wadm::ssl::{AcmeChallengeKind, SslConfig, SslDatabase};

const TOKEN: &str = "cf-dns01-test-token";

fn mint() -> String {
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: "alice".to_owned(),
        role: UserRole::Admin,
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

fn provider(mock: &CloudflareMock) -> CloudflareProvider {
    CloudflareProvider::new(&mock.base_url(), TOKEN).with_retry_delays(vec![Duration::ZERO; 2])
}

async fn mock() -> CloudflareMock {
    CloudflareMock::start(MockConfig {
        token: TOKEN.into(),
        ..MockConfig::default()
    })
    .await
}

#[test]
fn challenge_record_name_strips_wildcard() {
    assert_eq!(
        challenge_record_name("example.com"),
        "_acme-challenge.example.com"
    );
    assert_eq!(
        challenge_record_name("*.example.com"),
        "_acme-challenge.example.com"
    );
    assert_eq!(
        challenge_record_name("*.Panel.Example.COM."),
        "_acme-challenge.panel.example.com"
    );
}

#[tokio::test]
async fn present_writes_txt_in_zone_and_cleanup_deletes_it() {
    let mock = mock().await;
    let p = provider(&mock);
    let id = present(
        &p,
        "zone1",
        "example.com",
        "*.example.com",
        "digest-abc_123",
    )
    .await
    .unwrap();

    let records = mock.records("zone1");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], id);
    assert_eq!(records[0]["type"], "TXT");
    assert_eq!(records[0]["name"], "_acme-challenge.example.com");
    assert_eq!(records[0]["content"], "\"digest-abc_123\"");
    assert_eq!(records[0]["ttl"], 60);
    assert_ne!(records[0]["proxied"], true, "TXT records are never proxied");
    assert_eq!(records[0]["comment"], "managed by wadm");

    cleanup(&p, "zone1", &id).await;
    assert!(mock.records("zone1").is_empty());
    // Removing something that is already gone must not panic or fail the issuance.
    cleanup(&p, "zone1", &id).await;
}

#[tokio::test]
async fn present_refuses_names_outside_the_zone_and_publishes_nothing() {
    let mock = mock().await;
    let p = provider(&mock);
    assert!(present(&p, "zone1", "example.com", "panel.other.org", "d")
        .await
        .is_err());
    assert!(
        present(&p, "zone1", "example.com", "example.com.evil.org", "d")
            .await
            .is_err()
    );
    assert!(mock.records("zone1").is_empty());
}

#[tokio::test]
async fn cleanup_runs_even_when_validation_fails() {
    let mock = mock().await;
    let p = provider(&mock);

    let failed: Result<(), String> = run_with_cleanup(&p, "zone1", |ids| {
        let p = &p;
        async move {
            let id = present(p, "zone1", "example.com", "example.com", "d1")
                .await
                .map_err(|e| e.to_string())?;
            ids.lock().unwrap().push(id);
            Err("ACME challenge validation failed".to_string())
        }
    })
    .await;
    assert_eq!(
        failed,
        Err("ACME challenge validation failed".to_string()),
        "the original error is kept"
    );
    assert!(
        mock.records("zone1").is_empty(),
        "the TXT record must not outlive a failed validation"
    );

    let ok: Result<u8, String> = run_with_cleanup(&p, "zone1", |ids| {
        let p = &p;
        async move {
            let id = present(p, "zone1", "example.com", "example.com", "d2")
                .await
                .map_err(|e| e.to_string())?;
            ids.lock().unwrap().push(id);
            Ok(7)
        }
    })
    .await;
    assert_eq!(ok, Ok(7));
    assert!(
        mock.records("zone1").is_empty(),
        "and not a successful one either"
    );
}

#[tokio::test]
async fn cleanup_failures_do_not_replace_the_validation_error() {
    let mock = mock().await;
    let p = provider(&mock);
    let result: Result<(), String> = run_with_cleanup(&p, "zone1", |ids| async move {
        ids.lock()
            .unwrap()
            .push("rec-that-never-existed".to_string());
        Err("boom".to_string())
    })
    .await;
    assert_eq!(result, Err("boom".to_string()));
}

// ---- API ----------------------------------------------------------------

struct Harness {
    _dir: TempDir,
    mock: CloudflareMock,
    audit: Arc<AuditLogger>,
    dns: Arc<DnsService>,
    jobs: Arc<JobManager>,
}

async fn harness() -> Harness {
    let dir = TempDir::new().unwrap();
    let mock = mock().await;
    let cipher = CredentialCipher::load_or_create(dir.path()).unwrap();
    let db = Arc::new(DnsDatabase::new(dir.path().join("wadm.db"), cipher).unwrap());
    let dns = DnsService::with_options(
        db,
        DnsServiceOptions {
            base_url_override: Some(mock.base_url()),
            retry_delays: Some(vec![]),
            ..DnsServiceOptions::default()
        },
    );
    let audit = Arc::new(AuditLogger::new(dir.path().join("audit.db")).unwrap());
    let jobs = JobManager::new(Arc::new(
        JobDatabase::new(dir.path().join("jobs.db")).unwrap(),
    ));
    Harness {
        _dir: dir,
        mock,
        audit,
        dns,
        jobs,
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
                .app_data(web::Data::new($h.dns.clone()))
                .app_data(web::Data::new($h.audit.clone()))
                .app_data(web::Data::new($h.jobs.clone()))
                .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
        )
        .await
    }};
}

fn post(uri: &str, body: Value) -> actix_http::Request {
    TestRequest::post()
        .uri(uri)
        .insert_header((header::AUTHORIZATION, format!("Bearer {}", mint())))
        .set_json(body)
        .to_request()
}

fn put(uri: &str, body: Value) -> actix_http::Request {
    TestRequest::put()
        .uri(uri)
        .insert_header((header::AUTHORIZATION, format!("Bearer {}", mint())))
        .set_json(body)
        .to_request()
}

#[actix_web::test]
async fn wildcard_with_http01_is_rejected_400() {
    let h = harness().await;
    let app = app!(h);
    for body in [
        json!({"domain": "*.example.com", "email": "a@example.com"}),
        json!({"domain": "*.example.com", "email": "a@example.com", "challenge": "http-01"}),
    ] {
        let r = test::call_service(&app, post("/api/ssl/letsencrypt", body)).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let body: Value = test::read_body_json(r).await;
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .to_lowercase()
                .contains("wildcard"),
            "{body}"
        );
        assert!(
            body["fix"].as_str().is_some_and(|f| f.contains("DNS-01")),
            "tell the admin what to choose instead: {body}"
        );
    }
}

#[actix_web::test]
async fn unknown_challenge_names_are_rejected() {
    let h = harness().await;
    let app = app!(h);
    let r = test::call_service(
        &app,
        post("/api/ssl/letsencrypt", json!({"domain": "panel.example.com", "email": "a@example.com", "challenge": "tls-alpn-01"})),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn dns01_without_connected_provider_is_409_with_fix_text() {
    let h = harness().await;
    let app = app!(h);
    let r = test::call_service(
        &app,
        post(
            "/api/ssl/letsencrypt",
            json!({"domain": "*.example.com", "email": "a@example.com", "challenge": "dns-01"}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let body: Value = test::read_body_json(r).await;
    assert!(
        body["fix"].as_str().unwrap().contains("Connect Cloudflare"),
        "{body}"
    );
}

#[actix_web::test]
async fn dns01_for_a_domain_outside_the_connected_zones_is_400() {
    let h = harness().await;
    let app = app!(h);
    let r = test::call_service(
        &app,
        put("/api/dns/providers/cloudflare", json!({"token": TOKEN})),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = test::call_service(
        &app,
        post(
            "/api/ssl/letsencrypt",
            json!({"domain": "panel.other.org", "email": "a@example.com", "challenge": "dns-01"}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        h.mock
            .requests()
            .iter()
            .filter(|r| r.method != "GET")
            .count(),
        0,
        "no DNS writes while only checking"
    );
}

#[actix_web::test]
async fn wildcard_with_dns01_and_a_connected_zone_is_queued() {
    let h = harness().await;
    let app = app!(h);
    let r = test::call_service(
        &app,
        put("/api/dns/providers/cloudflare", json!({"token": TOKEN})),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = test::call_service(
        &app,
        post(
            "/api/ssl/letsencrypt",
            json!({"domain": "*.example.com", "email": "a@example.com", "challenge": "dns-01"}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = test::read_body_json(r).await;
    assert!(
        body["job_id"].as_str().is_some_and(|j| !j.is_empty()),
        "{body}"
    );
}

// ---- persistence and renewal -------------------------------------------------

#[test]
fn ssl_db_migration_defaults_existing_rows_to_http01() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wadm.db");
    {
        // The table exactly as an older WADM created it: no `challenge` column.
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE ssl_config (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 enabled BOOLEAN NOT NULL DEFAULT 0,
                 mode TEXT NOT NULL DEFAULT 'self_signed',
                 domain TEXT, email TEXT, cert_path TEXT, key_path TEXT,
                 auto_renew BOOLEAN NOT NULL DEFAULT 1,
                 force_https BOOLEAN NOT NULL DEFAULT 0,
                 https_port INTEGER NOT NULL DEFAULT 8168,
                 http_port INTEGER NOT NULL DEFAULT 80,
                 expires_at INTEGER, issuer TEXT,
                 updated_at TEXT NOT NULL
             );
             INSERT INTO ssl_config (id, enabled, mode, domain, email, updated_at)
             VALUES (1, 1, 'lets_encrypt', 'panel.example.com', 'a@example.com', datetime('now'));",
        )
        .unwrap();
    }
    let db = SslDatabase::new(path.clone()).unwrap();
    let config = db.get_config().unwrap();
    assert_eq!(config.challenge, "http-01");
    assert_eq!(
        config.domain.as_deref(),
        Some("panel.example.com"),
        "existing data survives"
    );

    db.set_challenge(AcmeChallengeKind::Dns01).unwrap();
    assert_eq!(db.get_config().unwrap().challenge, "dns-01");
    drop(db);
    // Opening it again (second start-up) must not fail on the already-migrated table.
    let db = SslDatabase::new(path).unwrap();
    assert_eq!(db.get_config().unwrap().challenge, "dns-01");
}

fn due_config(challenge: &str) -> SslConfig {
    SslConfig {
        enabled: true,
        mode: "lets_encrypt".into(),
        domain: Some("*.example.com".into()),
        email: Some("a@example.com".into()),
        auto_renew: true,
        expires_at: Some(1_000 + 10 * 86_400),
        challenge: challenge.into(),
        ..SslConfig::default()
    }
}

#[test]
fn renewal_uses_stored_challenge() {
    let now = 1_000;
    assert_eq!(
        renewal_request(&due_config("dns-01"), now),
        Some(RenewalRequest {
            domain: "*.example.com".into(),
            email: "a@example.com".into(),
            challenge: AcmeChallengeKind::Dns01,
            per_domain: false,
        })
    );
    assert_eq!(
        renewal_request(&due_config("http-01"), now)
            .unwrap()
            .challenge,
        AcmeChallengeKind::Http01
    );
    assert_eq!(
        renewal_request(&due_config("something-else"), now)
            .unwrap()
            .challenge,
        AcmeChallengeKind::Http01,
        "unknown stored values fall back to the original flow"
    );
}

#[test]
fn renewal_only_triggers_for_due_auto_renewing_lets_encrypt_certificates() {
    let now = 1_000;
    let mut not_due = due_config("http-01");
    not_due.expires_at = Some(now + 60 * 86_400);
    assert_eq!(renewal_request(&not_due, now), None);

    let mut manual = due_config("http-01");
    manual.auto_renew = false;
    assert_eq!(renewal_request(&manual, now), None);

    let mut custom = due_config("http-01");
    custom.mode = "custom_cert".into();
    assert_eq!(renewal_request(&custom, now), None);

    let mut disabled = due_config("http-01");
    disabled.enabled = false;
    assert_eq!(renewal_request(&disabled, now), None);

    let mut no_email = due_config("http-01");
    no_email.email = None;
    assert_eq!(renewal_request(&no_email, now), None);
}
