#![allow(dead_code)]
#[path = "support/cloudflare_mock.rs"]
mod cloudflare_mock;
#[path = "support/doh_mock.rs"]
mod doh_mock;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use chrono::Utc;
use cloudflare_mock::{CloudflareMock, MockConfig};
use doh_mock::DohMock;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::{json, Value};
use sysinfo::{Networks, System};
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::audit::AuditLogger;
use wadm::auth::UserRole;
use wadm::dns::credentials::CredentialCipher;
use wadm::dns::db::DnsDatabase;
use wadm::dns::service::{DnsService, DnsServiceOptions};
use wadm::dns::wizards::ContainerRuntime;
use wadm::jobs::{JobDatabase, JobManager};
use wadm::middleware::Auth;

const TOKEN: &str = "cf-verify-test-token";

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

/// Docker stand-in: the mail container state and the files inside it.
struct FakeDocker {
    inspect: Result<String, String>,
    files: Mutex<std::collections::HashMap<String, String>>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl FakeDocker {
    fn running(key_file: Option<&str>) -> Arc<Self> {
        let mut files = std::collections::HashMap::new();
        if let Some(k) = key_file {
            files.insert(
                "/tmp/docker-mailserver/opendkim/keys/example.com/mail.txt".to_string(),
                k.to_string(),
            );
        }
        Arc::new(Self {
            inspect: Ok("true|/var/mail;/tmp/docker-mailserver;".into()),
            files: Mutex::new(files),
            calls: Mutex::default(),
        })
    }
    fn with_inspect(inspect: Result<String, String>) -> Arc<Self> {
        Arc::new(Self {
            inspect,
            files: Mutex::default(),
            calls: Mutex::default(),
        })
    }
    fn mutating_calls(&self) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c[0] == "restart" || c.contains(&"setup".to_string()))
            .count()
    }
}

#[async_trait::async_trait]
impl ContainerRuntime for FakeDocker {
    async fn docker(&self, args: &[&str]) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .push(args.iter().map(|a| a.to_string()).collect());
        match args {
            ["inspect", ..] => self.inspect.clone(),
            ["exec", _, "cat", path] => self
                .files
                .lock()
                .unwrap()
                .get(*path)
                .cloned()
                .ok_or_else(|| "No such file".to_string()),
            _ => Err("unexpected".into()),
        }
    }
}

fn dkim_file(p_value: &str) -> String {
    format!("mail._domainkey\tIN\tTXT\t( \"v=DKIM1; h=sha256; k=rsa; \"\n\t  \"p={p_value}\" )  ; ----- DKIM key mail for example.com\n")
}

struct Harness {
    dir: TempDir,
    mock: CloudflareMock,
    audit: Arc<AuditLogger>,
    dns: Arc<DnsService>,
    jobs: Arc<JobManager>,
}

async fn harness_with(
    cfg: MockConfig,
    plan_ttl: Duration,
    runtime: Arc<FakeDocker>,
    doh: &DohMock,
) -> Harness {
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
            hetzner_base_url_override: None,
            retry_delays: Some(vec![]),
            plan_ttl,
            runtime: Some(runtime),
            doh_base: Some(doh.base_url()),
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

async fn harness(runtime: Arc<FakeDocker>, doh: &DohMock) -> Harness {
    harness_with(
        MockConfig::default(),
        Duration::from_secs(1800),
        runtime,
        doh,
    )
    .await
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

fn mail(domain: &str) -> Value {
    json!({"kind": "mail", "domain": domain, "ip": "203.0.113.5"})
}

/// Makes the public resolver agree with what a fully applied mail plan publishes.
fn publish_everything(doh: &DohMock, p_value: &str) {
    doh.answer("mail.example.com", "A", &["203.0.113.5"]);
    doh.answer("example.com", "MX", &["10 mail.example.com."]);
    doh.answer("example.com", "TXT", &["\"v=spf1 mx -all\""]);
    doh.answer(
        "mail._domainkey.example.com",
        "TXT",
        &[&format!("\"v=DKIM1; h=sha256; k=rsa; p={p_value}\"")],
    );
    doh.answer(
        "_dmarc.example.com",
        "TXT",
        &["\"v=DMARC1; p=none; rua=mailto:postmaster@example.com\""],
    );
    doh.answer("autoconfig.example.com", "CNAME", &["mail.example.com."]);
    doh.answer("autodiscover.example.com", "CNAME", &["mail.example.com."]);
    doh.answer(
        "_submission._tcp.example.com",
        "SRV",
        &["0 1 587 mail.example.com."],
    );
    doh.answer(
        "_imaps._tcp.example.com",
        "SRV",
        &["0 1 993 mail.example.com."],
    );
    doh.answer("5.113.0.203.in-addr.arpa", "PTR", &["mail.example.com."]);
}

fn check<'a>(body: &'a Value, id: &str) -> &'a Value {
    body["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no check {id} in {body}"))
}

macro_rules! applied_mail_plan {
    ($app:expr, $h:expr) => {{
        connect!($app);
        let plan = new_plan!($app, mail("example.com"));
        let id = plan["id"].as_str().unwrap().to_string();
        let done = run!($app, &id, "apply", json!({}));
        assert_eq!(done["status"], "applied", "{done}");
        id
    }};
}

macro_rules! verify {
    ($app:expr, $id:expr) => {{
        let r = call!($app, "GET", &format!("/api/dns/plans/{}/verify", $id));
        assert_eq!(r.status(), StatusCode::OK);
        let body: Value = test::read_body_json(r).await;
        body
    }};
}

#[actix_web::test]
async fn all_records_visible_reports_ok() {
    let doh = DohMock::start().await;
    publish_everything(&doh, "MIIBIjAN");
    let h = harness(FakeDocker::running(Some(&dkim_file("MIIBIjAN"))), &doh).await;
    let app = app!(h);
    let id = applied_mail_plan!(app, h);

    let body = verify!(app, id);
    for t in ["A", "MX", "TXT", "CNAME", "SRV"] {
        assert_eq!(
            check(&body, &format!("records_visible:{t}"))["status"],
            "ok",
            "{t}: {body}"
        );
    }
    assert_eq!(check(&body, "ptr_matches")["status"], "ok");
    assert_eq!(check(&body, "port25_hint")["status"], "manual");
    assert!(check(&body, "port25_hint")["fix"]
        .as_str()
        .unwrap()
        .contains("25"));
    assert_eq!(check(&body, "webmail_link")["link"], "/apps/mailserver/");
    assert!(doh
        .queries()
        .iter()
        .all(|(_, _, accept)| accept.as_deref() == Some("application/dns-json")));
}

#[actix_web::test]
async fn missing_mx_reports_pending() {
    let doh = DohMock::start().await;
    publish_everything(&doh, "MIIBIjAN");
    doh.remove("example.com", "MX");
    let h = harness(FakeDocker::running(Some(&dkim_file("MIIBIjAN"))), &doh).await;
    let app = app!(h);
    let id = applied_mail_plan!(app, h);

    let body = verify!(app, id);
    assert_eq!(check(&body, "records_visible:MX")["status"], "pending");
    assert!(check(&body, "records_visible:MX")["fix"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .contains("wait"));
    assert_eq!(check(&body, "records_visible:A")["status"], "ok");
}

#[actix_web::test]
async fn a_wrong_value_is_pending_not_ok() {
    let doh = DohMock::start().await;
    publish_everything(&doh, "MIIBIjAN");
    doh.answer("example.com", "MX", &["10 other.host.net."]);
    let h = harness(FakeDocker::running(Some(&dkim_file("MIIBIjAN"))), &doh).await;
    let app = app!(h);
    let id = applied_mail_plan!(app, h);
    let body = verify!(app, id);
    assert_eq!(check(&body, "records_visible:MX")["status"], "pending");
}

#[actix_web::test]
async fn a_long_chunked_dkim_answer_still_matches() {
    let long_p = "B".repeat(700);
    let doh = DohMock::start().await;
    publish_everything(&doh, "unused");
    let full = format!("v=DKIM1; h=sha256; k=rsa; p={long_p}");
    let chunks: Vec<String> = full
        .as_bytes()
        .chunks(255)
        .map(|c| format!("\"{}\"", std::str::from_utf8(c).unwrap()))
        .collect();
    doh.answer("mail._domainkey.example.com", "TXT", &[&chunks.join(" ")]);
    let h = harness(FakeDocker::running(Some(&dkim_file(&long_p))), &doh).await;
    let app = app!(h);
    let id = applied_mail_plan!(app, h);
    let body = verify!(app, id);
    assert_eq!(
        check(&body, "records_visible:TXT")["status"],
        "ok",
        "{body}"
    );
}

#[actix_web::test]
async fn ptr_mismatch_reports_manual_with_provider_text() {
    let doh = DohMock::start().await;
    publish_everything(&doh, "MIIBIjAN");
    doh.answer(
        "5.113.0.203.in-addr.arpa",
        "PTR",
        &["vps123.hosting.example."],
    );
    let h = harness(FakeDocker::running(Some(&dkim_file("MIIBIjAN"))), &doh).await;
    let app = app!(h);
    let id = applied_mail_plan!(app, h);

    let body = verify!(app, id);
    let ptr = check(&body, "ptr_matches");
    assert_eq!(ptr["status"], "manual");
    let fix = ptr["fix"].as_str().unwrap();
    assert!(
        fix.contains("203.0.113.5") && fix.contains("mail.example.com"),
        "{fix}"
    );
    assert!(fix.to_lowercase().contains("hosting provider"), "{fix}");
}

#[actix_web::test]
async fn doh_failure_reports_warn_not_error() {
    let doh = DohMock::start().await;
    publish_everything(&doh, "MIIBIjAN");
    let h = harness(FakeDocker::running(Some(&dkim_file("MIIBIjAN"))), &doh).await;
    let app = app!(h);
    let id = applied_mail_plan!(app, h);
    doh.fail_all(500);

    let body = verify!(app, id);
    assert_eq!(check(&body, "records_visible:MX")["status"], "warn");
    assert_eq!(check(&body, "ptr_matches")["status"], "warn");
    assert!(check(&body, "records_visible:MX")["fix"].as_str().is_some());
}

#[actix_web::test]
async fn nothing_is_checked_for_records_that_were_not_created() {
    let doh = DohMock::start().await;
    publish_everything(&doh, "MIIBIjAN");
    let h = harness(FakeDocker::running(Some(&dkim_file("MIIBIjAN"))), &doh).await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, mail("example.com"));
    let id = plan["id"].as_str().unwrap();
    let body = verify!(app, id);
    assert_eq!(
        check(&body, "records_visible:MX")["status"],
        "pending",
        "an unapplied plan has nothing to see yet"
    );
}

#[actix_web::test]
async fn verifying_another_admins_plan_is_404() {
    let doh = DohMock::start().await;
    let h = harness(FakeDocker::running(Some(&dkim_file("MIIBIjAN"))), &doh).await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, mail("example.com"));
    let id = plan["id"].as_str().unwrap();
    let r = test::call_service(
        &app,
        req_as(
            "mallory",
            "GET",
            &format!("/api/dns/plans/{id}/verify"),
            None,
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(doh.queries().is_empty());
}

#[actix_web::test]
async fn a_panel_plan_gets_record_checks_but_no_mail_checks() {
    let doh = DohMock::start().await;
    doh.answer("panel.example.com", "A", &["203.0.113.5"]);
    let h = harness(FakeDocker::running(None), &doh).await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(
        app,
        json!({"kind":"panel","domain":"panel.example.com","ip":"203.0.113.5"})
    );
    let id = plan["id"].as_str().unwrap().to_string();
    run!(app, &id, "apply", json!({}));
    let body = verify!(app, id);
    assert_eq!(check(&body, "records_visible:A")["status"], "ok");
    let ids: Vec<&str> = body["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["records_visible:A"]);
}
