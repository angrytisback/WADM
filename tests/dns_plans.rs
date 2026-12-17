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
use wadm::audit::logger::AuditLogQuery;
use wadm::audit::AuditLogger;
use wadm::auth::UserRole;
use wadm::dns::credentials::CredentialCipher;
use wadm::dns::db::DnsDatabase;
use wadm::dns::service::{DnsService, DnsServiceOptions};
use wadm::jobs::{JobDatabase, JobManager};
use wadm::middleware::Auth;

const TOKEN: &str = "cf-plan-test-token";

fn mint(username: &str) -> String {
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: username.to_owned(),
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

struct Harness {
    dir: TempDir,
    mock: CloudflareMock,
    audit: Arc<AuditLogger>,
    dns: Arc<DnsService>,
    jobs: Arc<JobManager>,
}

async fn harness_with(cfg: MockConfig, plan_ttl: Duration) -> Harness {
    let dir = TempDir::new().unwrap();
    let mock = CloudflareMock::start(MockConfig {
        token: TOKEN.into(),
        ..cfg
    })
    .await;
    let cipher = CredentialCipher::load_or_create(dir.path()).unwrap();
    let db = Arc::new(DnsDatabase::new(dir.path().join("wadm.db"), cipher).unwrap());
    let dns = DnsService::with_options(
        db,
        DnsServiceOptions {
            base_url_override: Some(mock.base_url()),
            retry_delays: Some(vec![]),
            plan_ttl,
            ..DnsServiceOptions::default()
        },
    );
    let audit = Arc::new(AuditLogger::new(dir.path().join("audit.db")).unwrap());
    dns.attach_audit(audit.clone());
    let jobs = JobManager::new(Arc::new(
        JobDatabase::new(dir.path().join("jobs.db")).unwrap(),
    ));
    Harness {
        dir,
        mock,
        audit,
        dns,
        jobs,
    }
}

async fn harness(cfg: MockConfig) -> Harness {
    harness_with(cfg, Duration::from_secs(1800)).await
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

fn req_as(user: &str, method: &str, uri: &str, body: Option<Value>) -> actix_http::Request {
    let mut r = match method {
        "GET" => TestRequest::get(),
        "PUT" => TestRequest::put(),
        "DELETE" => TestRequest::delete(),
        _ => TestRequest::post(),
    }
    .uri(uri)
    .insert_header((header::AUTHORIZATION, format!("Bearer {}", mint(user))));
    if let Some(b) = body {
        r = r.set_json(b);
    }
    r.to_request()
}

fn req(method: &str, uri: &str, body: Option<Value>) -> actix_http::Request {
    req_as("alice", method, uri, body)
}

macro_rules! call {
    ($app:expr, $method:expr, $uri:expr) => {
        test::call_service(&$app, req($method, $uri, None)).await
    };
    ($app:expr, $method:expr, $uri:expr, $body:expr) => {
        test::call_service(&$app, req($method, $uri, Some($body))).await
    };
}

macro_rules! connect {
    ($app:expr) => {{
        let r = call!($app, "PUT", "/api/dns/providers/cloudflare", json!({"token": TOKEN}));
        assert_eq!(r.status(), StatusCode::OK);
    }};
}

macro_rules! new_plan {
    ($app:expr, $body:expr) => {{
        let r = call!($app, "POST", "/api/dns/plans", $body);
        assert_eq!(r.status(), StatusCode::OK, "creating plan");
        let plan: Value = test::read_body_json(r).await;
        plan
    }};
}

macro_rules! run {
    ($app:expr, $id:expr, $op:expr, $body:expr) => {{
        let r = call!(
            $app,
            "POST",
            &format!("/api/dns/plans/{}/{}", $id, $op),
            $body
        );
        assert_eq!(r.status(), StatusCode::OK, "{} plan", $op);
        // The job worker runs in the background; wait until the plan settles.
        let mut plan = Value::Null;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let r = call!($app, "GET", &format!("/api/dns/plans/{}", $id));
            plan = test::read_body_json(r).await;
            if plan["status"] != "applying" {
                break;
            }
        }
        plan
    }};
}

fn panel(domain: &str) -> Value {
    json!({"kind": "panel", "domain": domain, "ip": "203.0.113.5"})
}

fn existing_a(name: &str, ip: &str) -> (String, Value) {
    (
        "zone1".into(),
        json!({"type":"A","name":name,"content":ip,"ttl":300,"proxied":false}),
    )
}

fn writes(mock: &CloudflareMock) -> usize {
    mock.requests().iter().filter(|r| r.method != "GET").count()
}

#[actix_web::test]
async fn plan_is_read_only() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    assert_eq!(plan["status"], "pending");
    assert_eq!(plan["zone_name"], "example.com");
    assert_eq!(plan["items"][0]["action"]["kind"], "create");
    assert_eq!(plan["items"][0]["desired"]["name"], "panel.example.com");
    assert_eq!(writes(&h.mock), 0, "planning must not write");
    assert!(h.mock.records("zone1").is_empty());
}

#[actix_web::test]
async fn domains_outside_every_connected_zone_are_400_and_nothing_is_written() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    connect!(app);
    for domain in [
        "panel.other.org",
        "example.com.evil.org",
        "evilexample.com",
        "not a host",
    ] {
        let r = call!(app, "POST", "/api/dns/plans", panel(domain));
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{domain}");
    }
    assert_eq!(writes(&h.mock), 0);
}

#[actix_web::test]
async fn plan_without_a_public_ip_asks_for_one() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    connect!(app);
    let r = call!(
        app,
        "POST",
        "/api/dns/plans",
        json!({"kind":"panel","domain":"panel.example.com","ip":"192.168.1.10"})
    );
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let text = String::from_utf8(test::read_body(r).await.to_vec()).unwrap();
    assert!(text.contains("public_ip_required"), "{text}");
    assert_eq!(writes(&h.mock), 0);
}

#[actix_web::test]
async fn apply_creates_records_with_the_managed_comment() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    let id = plan["id"].as_str().unwrap();
    let done = run!(app, id, "apply", json!({}));
    assert_eq!(done["status"], "applied");
    assert_eq!(done["items"][0]["state"]["kind"], "created");
    let recs = h.mock.records("zone1");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["name"], "panel.example.com");
    assert_eq!(recs[0]["content"], "203.0.113.5");
    assert_eq!(recs[0]["comment"], "managed by wadm");
    assert_eq!(recs[0]["proxied"], false);
}

#[actix_web::test]
async fn a_second_identical_plan_is_unchanged_and_writes_nothing() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    connect!(app);
    let first = new_plan!(app, panel("panel.example.com"));
    run!(app, first["id"].as_str().unwrap(), "apply", json!({}));
    let before = writes(&h.mock);

    let second = new_plan!(app, panel("panel.example.com"));
    assert_eq!(second["items"][0]["action"]["kind"], "unchanged");
    let done = run!(app, second["id"].as_str().unwrap(), "apply", json!({}));
    assert_eq!(done["status"], "applied");
    assert_eq!(writes(&h.mock), before);
    assert_eq!(h.mock.records("zone1").len(), 1);
}

#[actix_web::test]
async fn a_conflict_without_overwrite_is_skipped_and_reported() {
    let h = harness(MockConfig {
        records: vec![existing_a("panel.example.com", "198.51.100.9")],
        ..MockConfig::default()
    })
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    assert_eq!(plan["items"][0]["action"]["kind"], "conflict");
    assert_eq!(
        plan["items"][0]["action"]["existing"][0]["content"],
        "198.51.100.9"
    );

    let done = run!(
        app,
        plan["id"].as_str().unwrap(),
        "apply",
        json!({"overwrite": []})
    );
    assert_eq!(done["status"], "incomplete");
    assert_eq!(done["items"][0]["state"]["kind"], "skipped");
    assert_eq!(
        h.mock.records("zone1")[0]["content"],
        "198.51.100.9",
        "must stay untouched"
    );
}

#[actix_web::test]
async fn overwrite_replaces_the_record_and_the_audit_trail_keeps_the_previous_value() {
    let h = harness(MockConfig {
        records: vec![existing_a("panel.example.com", "198.51.100.9")],
        ..MockConfig::default()
    })
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    let done = run!(
        app,
        plan["id"].as_str().unwrap(),
        "apply",
        json!({"overwrite": [0]})
    );
    assert_eq!(done["status"], "applied");
    assert_eq!(done["items"][0]["state"]["kind"], "updated");
    assert_eq!(
        done["items"][0]["state"]["previous"]["content"],
        "198.51.100.9"
    );
    assert_eq!(h.mock.records("zone1")[0]["content"], "203.0.113.5");

    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    assert!(
        logs.iter().any(|l| l.action == "DNS_PLAN_APPLY"
            && l.details
                .as_deref()
                .is_some_and(|d| d.contains("198.51.100.9"))),
        "previous value must be audited: {logs:?}"
    );
}

#[actix_web::test]
async fn overwriting_duplicate_records_leaves_exactly_one() {
    let h = harness(MockConfig {
        records: vec![
            existing_a("panel.example.com", "198.51.100.9"),
            existing_a("panel.example.com", "198.51.100.10"),
        ],
        ..MockConfig::default()
    })
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    assert_eq!(
        plan["items"][0]["action"]["existing"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let done = run!(
        app,
        plan["id"].as_str().unwrap(),
        "apply",
        json!({"overwrite": [0]})
    );
    assert_eq!(done["status"], "applied");
    let recs = h.mock.records("zone1");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["content"], "203.0.113.5");
}

#[actix_web::test]
async fn expired_plans_cannot_be_applied() {
    let h = harness_with(MockConfig::default(), Duration::ZERO).await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    let r = call!(
        app,
        "POST",
        &format!("/api/dns/plans/{}/apply", plan["id"].as_str().unwrap()),
        json!({})
    );
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(writes(&h.mock), 0);
}

#[actix_web::test]
async fn another_admins_plan_is_404_for_read_apply_and_revert() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    let id = plan["id"].as_str().unwrap();
    for (method, suffix, body) in [
        ("GET", "", None),
        ("POST", "/apply", Some(json!({}))),
        ("POST", "/revert", None),
    ] {
        let r = test::call_service(
            &app,
            req_as(
                "mallory",
                method,
                &format!("/api/dns/plans/{id}{suffix}"),
                body,
            ),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{method} {suffix}");
    }
    assert_eq!(writes(&h.mock), 0);
}

#[actix_web::test]
async fn partial_failure_is_resumable_and_revert_removes_only_what_was_created() {
    let unrelated = (
        "zone1".to_string(),
        json!({"type":"TXT","name":"example.com","content":"\"keep-me\"","ttl":300}),
    );
    let h = harness(MockConfig {
        records: vec![unrelated],
        ..MockConfig::default()
    })
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(
        app,
        json!({"kind":"panel","domain":"panel.example.com","ip":"203.0.113.5","ip6":"2606:4700::1111"})
    );
    assert_eq!(plan["items"].as_array().unwrap().len(), 2);
    let id = plan["id"].as_str().unwrap();

    h.mock.fail_write_number(2, 500);
    let first = run!(app, id, "apply", json!({}));
    assert_eq!(first["status"], "incomplete");
    assert_eq!(first["items"][0]["state"]["kind"], "created");
    assert_eq!(first["items"][1]["state"]["kind"], "failed");
    assert_eq!(
        h.mock.records("zone1").len(),
        2,
        "unrelated + first created"
    );

    let second = run!(app, id, "apply", json!({}));
    assert_eq!(second["status"], "applied", "{second}");
    assert_eq!(h.mock.records("zone1").len(), 3);

    let reverted = run!(app, id, "revert", json!(null));
    assert_eq!(reverted["status"], "reverted");
    let left = h.mock.records("zone1");
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["content"], "\"keep-me\"");
}

#[actix_web::test]
async fn revert_restores_an_overwritten_record() {
    let h = harness(MockConfig {
        records: vec![existing_a("panel.example.com", "198.51.100.9")],
        ..MockConfig::default()
    })
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    let id = plan["id"].as_str().unwrap();
    run!(app, id, "apply", json!({"overwrite": [0]}));
    let reverted = run!(app, id, "revert", json!(null));
    assert_eq!(reverted["status"], "reverted");
    let recs = h.mock.records("zone1");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["content"], "198.51.100.9");
}

#[actix_web::test]
async fn nothing_outside_the_zone_is_ever_written() {
    let h = harness(MockConfig {
        zones: vec![
            ("zone1".into(), "example.com".into()),
            ("zone2".into(), "other.org".into()),
        ],
        ..MockConfig::default()
    })
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.other.org"));
    assert_eq!(plan["zone_id"], "zone2");
    run!(app, plan["id"].as_str().unwrap(), "apply", json!({}));
    assert!(h.mock.records("zone1").is_empty());
    assert_eq!(h.mock.records("zone2").len(), 1);
    assert!(h
        .mock
        .requests()
        .iter()
        .filter(|r| r.method == "POST")
        .all(|r| r.path.contains("zone2")));
}

#[actix_web::test]
async fn apply_and_revert_are_audited() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, panel("panel.example.com"));
    let id = plan["id"].as_str().unwrap();
    run!(app, id, "apply", json!({}));
    run!(app, id, "revert", json!(null));
    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    for action in ["DNS_PLAN_APPLY", "DNS_PLAN_REVERT"] {
        assert!(
            logs.iter().any(|l| l.action == action
                && l.status == "SUCCESS"
                && l.details
                    .as_deref()
                    .is_some_and(|d| d.contains("panel.example.com"))),
            "{action} missing a job-level SUCCESS entry: {logs:?}"
        );
    }
    assert!(!serde_json::to_string(&logs).unwrap().contains(TOKEN));
    let _ = &h.dir;
}

#[actix_web::test]
async fn a_plan_interrupted_by_a_restart_can_be_applied_again() {
    use wadm::dns::planner::{PlanAction, PlanItem};
    use wadm::dns::plans::{ItemState, PlanKind, PlanStatus, StoredItem, StoredPlan};
    use wadm::dns::{DesiredRecord, RecordType};

    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("wadm.db");
    let cipher = CredentialCipher::load_or_create(dir.path()).unwrap();
    let db = DnsDatabase::new(db_path.clone(), cipher).unwrap();
    db.save_plan(&StoredPlan {
        id: "stuck".into(),
        owner: "alice".into(),
        zone_id: "zone1".into(),
        zone_name: "example.com".into(),
        kind: PlanKind::Panel,
        app_id: None,
        items: vec![StoredItem {
            item: PlanItem {
                index: 0,
                desired: DesiredRecord {
                    rtype: RecordType::A,
                    name: "panel.example.com".into(),
                    content: "203.0.113.5".into(),
                    ttl: 300,
                    priority: None,
                    proxied: false,
                },
                action: PlanAction::Create,
            },
            state: ItemState::Pending,
        }],
        status: PlanStatus::Applying,
        expires_at: i64::MAX,
    })
    .unwrap();
    drop(db);

    // Starting the service again is what a process restart does.
    let dns = DnsService::open(&db_path).unwrap();
    assert_eq!(
        dns.get_plan("alice", "stuck").unwrap().status,
        PlanStatus::Incomplete
    );
    assert!(
        dns.begin_apply("alice", "stuck").is_ok(),
        "must be applicable again"
    );
}
