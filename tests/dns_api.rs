#[path = "support/cloudflare_mock.rs"]
mod cloudflare_mock;

use std::sync::{Arc, Mutex};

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
use wadm::dns::service::DnsService;
use wadm::middleware::Auth;

const TOKEN: &str = "cf-SECRET-token-9f3a";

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

struct Harness {
    _dir: TempDir,
    mock: CloudflareMock,
    audit: Arc<AuditLogger>,
    dns: Arc<DnsService>,
}

async fn harness(cfg: MockConfig) -> Harness {
    let dir = TempDir::new().unwrap();
    let mock = CloudflareMock::start(MockConfig {
        token: TOKEN.into(),
        ..cfg
    })
    .await;
    let cipher = CredentialCipher::load_or_create(dir.path()).unwrap();
    let db = Arc::new(DnsDatabase::new(dir.path().join("wadm.db"), cipher).unwrap());
    let dns = DnsService::new_with_retry_delays(db, Some(mock.base_url()), vec![]);
    let audit = Arc::new(AuditLogger::new(dir.path().join("audit.db")).unwrap());
    Harness {
        _dir: dir,
        mock,
        audit,
        dns,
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
                .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
        )
        .await
    }};
}

fn req(
    method: &str,
    uri: &str,
    role: Option<UserRole>,
    body: Option<Value>,
) -> actix_http::Request {
    let mut r = match method {
        "GET" => TestRequest::get(),
        "PUT" => TestRequest::put(),
        "DELETE" => TestRequest::delete(),
        _ => TestRequest::post(),
    }
    .uri(uri);
    if let Some(role) = role {
        r = r.insert_header((header::AUTHORIZATION, format!("Bearer {}", mint("u", role))));
    }
    if let Some(b) = body {
        r = r.set_json(b);
    }
    r.to_request()
}

#[actix_web::test]
async fn non_admins_are_denied_on_every_dns_route() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    let routes = [
        ("GET", "/api/dns/providers"),
        ("PUT", "/api/dns/providers/cloudflare"),
        ("DELETE", "/api/dns/providers/cloudflare"),
        ("GET", "/api/dns/zones"),
        ("GET", "/api/dns/zones/zone1/records"),
    ];
    for (method, uri) in routes {
        for role in [UserRole::Viewer, UserRole::Operator] {
            let body = (method == "PUT").then(|| json!({"token": TOKEN}));
            let resp = test::call_service(&app, req(method, uri, Some(role), body)).await;
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "{method} {uri} as {role:?}"
            );
        }
        let resp = test::call_service(&app, req(method, uri, None, None)).await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri} anonymous"
        );
    }
    assert!(
        !h.dns.is_connected(),
        "denied calls must not store anything"
    );
}

#[actix_web::test]
async fn connect_returns_zones_and_never_echoes_the_token() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);

    let resp = test::call_service(
        &app,
        req(
            "PUT",
            "/api/dns/providers/cloudflare",
            Some(UserRole::Admin),
            Some(json!({"token": TOKEN})),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    assert!(
        !text.contains(TOKEN),
        "connect response leaked the token: {text}"
    );
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["zones"][0]["name"], "example.com");

    let resp = test::call_service(
        &app,
        req("GET", "/api/dns/providers", Some(UserRole::Admin), None),
    )
    .await;
    let text = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    assert!(!text.contains(TOKEN));
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        body[0],
        json!({"provider": "cloudflare", "connected": true})
    );

    // Neither the audit trail nor any later error text contains the token.
    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap();
    assert!(!serde_json::to_string(&logs.logs).unwrap().contains(TOKEN));
}

#[actix_web::test]
async fn connect_with_read_only_token_is_400_naming_the_permission_and_stores_nothing() {
    let h = harness(MockConfig {
        can_edit: false,
        ..MockConfig::default()
    })
    .await;
    let app = app!(h);
    let resp = test::call_service(
        &app,
        req(
            "PUT",
            "/api/dns/providers/cloudflare",
            Some(UserRole::Admin),
            Some(json!({"token": TOKEN})),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let text = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    assert!(text.contains("Edit"), "{text}");
    assert!(!text.contains(TOKEN));
    assert!(!h.dns.is_connected());
}

#[actix_web::test]
async fn connect_with_wrong_or_empty_token_is_400_and_stores_nothing() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    for token in ["not-the-token", "", "   ", "has space\nnewline"] {
        let resp = test::call_service(
            &app,
            req(
                "PUT",
                "/api/dns/providers/cloudflare",
                Some(UserRole::Admin),
                Some(json!({"token": token})),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "token {token:?}");
    }
    assert!(!h.dns.is_connected());
}

#[actix_web::test]
async fn disconnect_removes_the_token_and_later_calls_get_409_with_a_fix() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    test::call_service(
        &app,
        req(
            "PUT",
            "/api/dns/providers/cloudflare",
            Some(UserRole::Admin),
            Some(json!({"token": TOKEN})),
        ),
    )
    .await;
    let resp = test::call_service(
        &app,
        req(
            "DELETE",
            "/api/dns/providers/cloudflare",
            Some(UserRole::Admin),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!h.dns.is_connected());

    let resp = test::call_service(
        &app,
        req("GET", "/api/dns/zones", Some(UserRole::Admin), None),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body: Value = test::read_body_json(resp).await;
    assert!(
        body["fix"].as_str().is_some_and(|f| f.contains("Connect")),
        "{body}"
    );
}

#[actix_web::test]
async fn zones_and_records_are_listed_and_managed_records_are_flagged() {
    let h = harness(MockConfig {
        records: vec![
            ("zone1".into(), json!({"type":"A","name":"a.example.com","content":"203.0.113.1","ttl":300,"proxied":false})),
            ("zone1".into(), json!({"type":"A","name":"b.example.com","content":"203.0.113.2","ttl":300,"comment":"managed by wadm"})),
        ],
        ..MockConfig::default()
    })
    .await;
    let app = app!(h);
    test::call_service(
        &app,
        req(
            "PUT",
            "/api/dns/providers/cloudflare",
            Some(UserRole::Admin),
            Some(json!({"token": TOKEN})),
        ),
    )
    .await;

    let resp = test::call_service(
        &app,
        req("GET", "/api/dns/zones", Some(UserRole::Admin), None),
    )
    .await;
    let zones: Value = test::read_body_json(resp).await;
    assert_eq!(zones[0]["id"], "zone1");

    let resp = test::call_service(
        &app,
        req(
            "GET",
            "/api/dns/zones/zone1/records",
            Some(UserRole::Admin),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let records: Value = test::read_body_json(resp).await;
    assert_eq!(records.as_array().unwrap().len(), 2);
    assert_eq!(records[0]["managed"], false);
    assert_eq!(records[1]["managed"], true);

    let resp = test::call_service(
        &app,
        req(
            "GET",
            "/api/dns/zones/..%2Fx/records",
            Some(UserRole::Admin),
            None,
        ),
    )
    .await;
    assert!(resp.status().is_client_error());
    assert!(h.mock.requests().iter().all(|r| !r.path.contains("..")));
}

#[actix_web::test]
async fn connect_and_disconnect_are_audited_without_the_token() {
    let h = harness(MockConfig::default()).await;
    let app = app!(h);
    test::call_service(
        &app,
        req(
            "PUT",
            "/api/dns/providers/cloudflare",
            Some(UserRole::Admin),
            Some(json!({"token": TOKEN})),
        ),
    )
    .await;
    test::call_service(
        &app,
        req(
            "PUT",
            "/api/dns/providers/cloudflare",
            Some(UserRole::Admin),
            Some(json!({"token": "bad"})),
        ),
    )
    .await;
    test::call_service(
        &app,
        req(
            "DELETE",
            "/api/dns/providers/cloudflare",
            Some(UserRole::Admin),
            None,
        ),
    )
    .await;

    let logs = h.audit.query_logs(AuditLogQuery::default()).unwrap().logs;
    let find = |action: &str, status: &str| {
        logs.iter()
            .any(|l| l.action == action && l.status == status)
    };
    assert!(find("DNS_PROVIDER_CONNECT", "SUCCESS"));
    assert!(find("DNS_PROVIDER_CONNECT", "FAILURE"));
    assert!(find("DNS_PROVIDER_DISCONNECT", "SUCCESS"));
    assert!(!serde_json::to_string(&logs).unwrap().contains(TOKEN));
}
