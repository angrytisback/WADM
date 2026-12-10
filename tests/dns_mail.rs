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
use wadm::dns::wizards::ContainerRuntime;
use wadm::jobs::{JobDatabase, JobManager};
use wadm::middleware::Auth;

const TOKEN: &str = "cf-mail-test-token";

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

async fn harness_with(cfg: MockConfig, plan_ttl: Duration, runtime: Arc<FakeDocker>) -> Harness {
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
            runtime: Some(runtime),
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

async fn harness(cfg: MockConfig, runtime: Arc<FakeDocker>) -> Harness {
    harness_with(cfg, Duration::from_secs(1800), runtime).await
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

fn writes(mock: &CloudflareMock) -> usize {
    mock.requests().iter().filter(|r| r.method != "GET").count()
}

fn txt_at(mock: &CloudflareMock, name: &str) -> Vec<Value> {
    mock.records("zone1")
        .into_iter()
        .filter(|r| r["type"] == "TXT" && r["name"] == name)
        .collect()
}

#[actix_web::test]
async fn mail_plan_without_a_running_container_is_409_with_fix_text() {
    for inspect in [
        Err("No such object: mailserver".to_string()),
        Ok("false|/tmp/docker-mailserver;".to_string()),
    ] {
        let h = harness(MockConfig::default(), FakeDocker::with_inspect(inspect)).await;
        let app = app!(h);
        connect!(app);
        let r = call!(app, "POST", "/api/dns/plans", mail("example.com"));
        assert_eq!(r.status(), StatusCode::CONFLICT);
        let body: Value = test::read_body_json(r).await;
        assert!(
            body["error"].as_str().unwrap().contains("not running"),
            "{body}"
        );
        assert!(
            body["fix"]
                .as_str()
                .unwrap()
                .contains("Start the Mailserver app"),
            "{body}"
        );
        assert_eq!(writes(&h.mock), 0);
    }
}

#[actix_web::test]
async fn mail_plan_for_a_stack_without_the_dkim_volume_asks_for_a_stack_update() {
    let docker = FakeDocker::with_inspect(Ok("true|/var/mail;/var/mail-state;".into()));
    let h = harness(MockConfig::default(), docker.clone()).await;
    let app = app!(h);
    connect!(app);
    let r = call!(app, "POST", "/api/dns/plans", mail("example.com"));
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let body: Value = test::read_body_json(r).await;
    assert_eq!(body["fix"], "update_mailserver_stack");
    assert_eq!(
        docker.mutating_calls(),
        0,
        "must not generate keys into a volume-less container"
    );
}

#[actix_web::test]
async fn mail_plan_without_a_public_ip_fails_before_touching_the_container() {
    let docker = FakeDocker::running(None);
    let h = harness(MockConfig::default(), docker.clone()).await;
    let app = app!(h);
    connect!(app);
    let r = call!(
        app,
        "POST",
        "/api/dns/plans",
        json!({"kind":"mail","domain":"example.com","ip":"192.168.0.4"})
    );
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        docker.mutating_calls(),
        0,
        "no key generation/restart for a plan that cannot succeed"
    );
}

#[actix_web::test]
async fn mail_plan_applies_the_full_record_set() {
    let h = harness(
        MockConfig::default(),
        FakeDocker::running(Some(&dkim_file("MIIBIjAN"))),
    )
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, mail("example.com"));
    assert_eq!(
        plan["items"].as_array().unwrap().len(),
        9,
        "A, MX, SPF, DKIM, DMARC, 2 CNAME, 2 SRV"
    );
    let id = plan["id"].as_str().unwrap();
    let done = run!(app, id, "apply", json!({}));
    assert_eq!(done["status"], "applied", "{done}");

    let recs = h.mock.records("zone1");
    assert_eq!(recs.len(), 9);
    let find = |t: &str, n: &str| {
        recs.iter()
            .find(|r| r["type"] == t && r["name"] == n)
            .unwrap_or_else(|| panic!("missing {t} {n}: {recs:?}"))
    };
    assert_eq!(find("MX", "example.com")["content"], "mail.example.com");
    assert_eq!(find("MX", "example.com")["priority"], 10);
    assert_eq!(find("TXT", "example.com")["content"], "\"v=spf1 mx -all\"");
    assert!(find("TXT", "mail._domainkey.example.com")["content"]
        .as_str()
        .unwrap()
        .contains("p=MIIBIjAN"));
    assert_eq!(
        find("CNAME", "autoconfig.example.com")["content"],
        "mail.example.com"
    );
    assert_eq!(
        find("SRV", "_submission._tcp.example.com")["data"]["port"],
        587
    );
    assert_eq!(find("SRV", "_imaps._tcp.example.com")["data"]["port"], 993);
    assert!(recs
        .iter()
        .all(|r| r["proxied"] != true && r["comment"] == "managed by wadm"));
}

#[actix_web::test]
async fn long_dkim_key_is_accepted_and_chunked_on_write() {
    let long_p = "A".repeat(700);
    let h = harness(
        MockConfig::default(),
        FakeDocker::running(Some(&dkim_file(&long_p))),
    )
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, mail("example.com"));
    let done = run!(app, plan["id"].as_str().unwrap(), "apply", json!({}));
    assert_eq!(done["status"], "applied", "{done}");

    let stored = txt_at(&h.mock, "mail._domainkey.example.com");
    assert_eq!(stored.len(), 1);
    let content = stored[0]["content"].as_str().unwrap();
    let chunks: Vec<&str> = content.trim_matches('"').split("\" \"").collect();
    assert!(chunks.len() >= 3, "{content}");
    assert!(
        chunks.iter().all(|c| c.len() <= 255),
        "every chunk must fit one DNS string"
    );
    assert_eq!(
        chunks.concat(),
        format!("v=DKIM1; h=sha256; k=rsa; p={long_p}")
    );
}

#[actix_web::test]
async fn two_spf_records_overwrite_leaves_exactly_one() {
    let spf = |v: &str| {
        (
            "zone1".to_string(),
            json!({"type":"TXT","name":"example.com","content":v,"ttl":300}),
        )
    };
    let h = harness(
        MockConfig {
            records: vec![
                spf("\"v=spf1 a -all\""),
                spf("\"v=spf1 include:_spf.example.net -all\""),
            ],
            ..MockConfig::default()
        },
        FakeDocker::running(Some(&dkim_file("MIIBIjAN"))),
    )
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, mail("example.com"));
    let spf_item = plan["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["desired"]["content"] == "v=spf1 mx -all")
        .unwrap();
    assert_eq!(spf_item["action"]["kind"], "conflict");
    assert_eq!(
        spf_item["action"]["existing"].as_array().unwrap().len(),
        2,
        "both duplicates are shown"
    );
    let idx = spf_item["index"].as_u64().unwrap();
    let id = plan["id"].as_str().unwrap();

    let first = run!(app, id, "apply", json!({"overwrite": []}));
    assert_eq!(first["status"], "incomplete");
    assert_eq!(
        txt_at(&h.mock, "example.com").len(),
        2,
        "without consent both stay"
    );

    let second = run!(app, id, "apply", json!({"overwrite": [idx]}));
    assert_eq!(second["status"], "applied", "{second}");
    let spfs = txt_at(&h.mock, "example.com");
    assert_eq!(spfs.len(), 1);
    assert_eq!(spfs[0]["content"], "\"v=spf1 mx -all\"");
}

#[actix_web::test]
async fn an_existing_a_record_on_autoconfig_is_a_conflict_not_a_silent_cname() {
    let h = harness(
        MockConfig {
            records: vec![("zone1".into(), json!({"type":"A","name":"autoconfig.example.com","content":"198.51.100.7","ttl":300}))],
            ..MockConfig::default()
        },
        FakeDocker::running(Some(&dkim_file("MIIBIjAN"))),
    )
    .await;
    let app = app!(h);
    connect!(app);
    let plan = new_plan!(app, mail("example.com"));
    let item = plan["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["desired"]["name"] == "autoconfig.example.com")
        .unwrap();
    assert_eq!(item["action"]["kind"], "conflict");
    let id = plan["id"].as_str().unwrap();
    run!(app, id, "apply", json!({}));
    assert!(
        h.mock
            .records("zone1")
            .iter()
            .any(|r| r["type"] == "A" && r["name"] == "autoconfig.example.com"),
        "the user's A record must survive an unapproved apply"
    );
}

#[actix_web::test]
async fn mailserver_install_without_a_valid_domain_is_400_and_opens_no_ports() {
    let h = harness(MockConfig::default(), FakeDocker::running(None)).await;
    let proxy =
        Arc::new(wadm::proxy::db::ProxyDatabase::new(h.dir.path().join("proxy.db")).unwrap());
    let app = {
        let (tx, _) = tokio::sync::broadcast::channel::<wadm::api::monitor::SystemStats>(4);
        test::init_service(
            App::new()
                .app_data(web::Data::new(wadm::api::monitor::AppState {
                    sys: Mutex::new(System::new()),
                    networks: Mutex::new(Networks::new()),
                    metrics_sender: tx,
                }))
                .app_data(web::Data::new(h.audit.clone()))
                .app_data(web::Data::new(h.jobs.clone()))
                .app_data(web::Data::new(proxy))
                .app_data(web::Data::new(
                    wadm::drivers::DriverRegistry::detect_and_init(),
                ))
                .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
        )
        .await
    };
    for domain in [
        None,
        Some(""),
        Some("   "),
        Some("bad domain!"),
        Some("evil.com\n    privileged: true"),
    ] {
        let mut body = json!({"id": "mailserver", "allow_exposed_ports": true});
        if let Some(d) = domain {
            body["domain"] = json!(d);
        }
        let r = call!(app, "POST", "/api/apps/install", body);
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "domain {domain:?}");
        let text = String::from_utf8(test::read_body(r).await.to_vec()).unwrap();
        assert!(text.to_lowercase().contains("domain"), "{text}");
    }
    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    assert!(
        !logs.iter().any(|l| l.action == "APP_PORT_AUTHORIZED"),
        "no ports may be opened for a request that is rejected: {logs:?}"
    );
}

#[actix_web::test]
async fn other_apps_still_install_without_a_domain_check() {
    // Regression pin: the domain rule is specific to the mail server.
    let h = harness(MockConfig::default(), FakeDocker::running(None)).await;
    let proxy =
        Arc::new(wadm::proxy::db::ProxyDatabase::new(h.dir.path().join("proxy.db")).unwrap());
    let (tx, _) = tokio::sync::broadcast::channel::<wadm::api::monitor::SystemStats>(4);
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(wadm::api::monitor::AppState {
                sys: Mutex::new(System::new()),
                networks: Mutex::new(Networks::new()),
                metrics_sender: tx,
            }))
            .app_data(web::Data::new(h.audit.clone()))
            .app_data(web::Data::new(h.jobs.clone()))
            .app_data(web::Data::new(proxy))
            .app_data(web::Data::new(
                wadm::drivers::DriverRegistry::detect_and_init(),
            ))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;
    let r = call!(
        app,
        "POST",
        "/api/apps/install",
        json!({"id": "no-such-app"})
    );
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}
