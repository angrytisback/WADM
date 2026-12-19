#[path = "support/cloudflare_mock.rs"]
mod cloudflare_mock;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use cloudflare_mock::{CloudflareMock, MockConfig};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wadm::dns::credentials::CredentialCipher;
use wadm::dns::db::DnsDatabase;
use wadm::dns::hetzner::{to_fqdn, to_relative, HetznerDnsProvider};
use wadm::dns::service::{DnsService, DnsServiceOptions, CLOUDFLARE, HETZNER};
use wadm::dns::{DesiredRecord, DnsError, DnsProvider, RecordType};

const TOKEN: &str = "hz-SECRET-tok-456";
const CF_TOKEN: &str = "cf-SECRET-tok-789";

#[derive(Clone)]
struct HetznerConfig {
    zones: Vec<(String, String)>,
    token: String,
    records: Vec<(String, Value)>,
}

impl Default for HetznerConfig {
    fn default() -> Self {
        Self {
            zones: vec![("hz1".into(), "example.com".into())],
            token: TOKEN.into(),
            records: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    path: String,
    query: String,
    auth: Option<String>,
}

#[derive(Default)]
struct State {
    config: HetznerConfig,
    records: Vec<(String, Value)>,
    next_id: u32,
    failures: VecDeque<(u16, Option<String>)>,
    requests: Vec<RecordedRequest>,
}

#[derive(Clone)]
struct HetznerMock {
    state: Arc<Mutex<State>>,
    addr: SocketAddr,
}

impl HetznerMock {
    async fn start(config: HetznerConfig) -> Self {
        let mut state = State {
            config: config.clone(),
            ..State::default()
        };
        for (zone, mut rec) in config.records {
            state.next_id += 1;
            if rec.get("id").is_none() {
                rec["id"] = json!(format!("rec{}", state.next_id));
            }
            rec["zone_id"] = json!(zone);
            state.records.push((zone, rec));
        }
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        let app = Router::new().fallback(move |req: Request<Body>| {
            let state = shared.clone();
            async move { handle(state, req).await }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { state, addr }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn records(&self, zone: &str) -> Vec<Value> {
        self.state
            .lock()
            .unwrap()
            .records
            .iter()
            .filter(|(z, _)| z == zone)
            .map(|(_, r)| r.clone())
            .collect()
    }

    fn fail_next(&self, n: usize, status: u16) {
        let mut s = self.state.lock().unwrap();
        for _ in 0..n {
            s.failures.push_back((status, None));
        }
    }

    fn fail_next_with_message(&self, status: u16, message: &str) {
        self.state
            .lock()
            .unwrap()
            .failures
            .push_back((status, Some(message.to_string())));
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().unwrap().requests.clone()
    }
}

fn error_response(status: u16, message: &str) -> Response {
    let body = json!({ "error": { "message": message, "code": status } });
    (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
}

async fn handle(state: Arc<Mutex<State>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 1 << 20).await.unwrap_or_default();
    let body_json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let method = parts.method.to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let auth = parts
        .headers
        .get("auth-api-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut s = state.lock().unwrap();
    s.requests.push(RecordedRequest {
        path: path.clone(),
        query: query.clone(),
        auth: auth.clone(),
    });

    if let Some((status, message)) = s.failures.pop_front() {
        let mut resp = error_response(status, message.as_deref().unwrap_or("injected failure"));
        if status == 429 {
            resp.headers_mut()
                .insert("retry-after", "0".parse().unwrap());
        }
        return resp;
    }

    if auth.as_deref() != Some(s.config.token.as_str()) {
        return error_response(401, "Invalid authentication credentials");
    }

    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method.as_str(), segments.as_slice()) {
        ("GET", ["zones"]) => {
            let zones: Vec<Value> = s
                .config
                .zones
                .iter()
                .map(|(id, name)| json!({ "id": id, "name": name }))
                .collect();
            axum::Json(json!({
                "zones": zones,
                "meta": { "pagination": { "page": 1, "per_page": 100, "last_page": 1 } }
            }))
            .into_response()
        }
        ("GET", ["zones", zone_id]) => match s.config.zones.iter().find(|(id, _)| id == zone_id) {
            Some((id, name)) => {
                axum::Json(json!({ "zone": { "id": id, "name": name } })).into_response()
            }
            None => error_response(404, "zone not found"),
        },
        ("GET", ["records"]) => {
            let zone_id = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("zone_id="))
                .unwrap_or("");
            if !s.config.zones.iter().any(|(id, _)| id == zone_id) {
                return error_response(404, "zone not found");
            }
            let recs: Vec<Value> = s
                .records
                .iter()
                .filter(|(z, _)| z == zone_id)
                .map(|(_, r)| r.clone())
                .collect();
            axum::Json(json!({
                "records": recs,
                "meta": { "pagination": { "page": 1, "per_page": 100, "last_page": 1 } }
            }))
            .into_response()
        }
        ("POST", ["records"]) => {
            let zone_id = body_json["zone_id"].as_str().unwrap_or("").to_string();
            if !s.config.zones.iter().any(|(id, _)| id == &zone_id) {
                return error_response(404, "zone not found");
            }
            s.next_id += 1;
            let mut rec = body_json;
            rec["id"] = json!(format!("rec{}", s.next_id));
            s.records.push((zone_id, rec.clone()));
            axum::Json(json!({ "record": rec })).into_response()
        }
        ("PUT", ["records", id]) => {
            let found = s.records.iter_mut().find(|(_, r)| r["id"] == *id);
            match found {
                Some((zone, rec)) => {
                    let mut updated = body_json;
                    updated["id"] = json!(id);
                    if let Some(z) = updated["zone_id"].as_str() {
                        *zone = z.to_string();
                    }
                    *rec = updated.clone();
                    axum::Json(json!({ "record": updated })).into_response()
                }
                None => error_response(404, "record not found"),
            }
        }
        ("DELETE", ["records", id]) => {
            let before = s.records.len();
            s.records.retain(|(_, r)| r["id"] != *id);
            if s.records.len() == before {
                return error_response(404, "record not found");
            }
            axum::Json(json!({})).into_response()
        }
        _ => error_response(404, "unknown endpoint"),
    }
}

fn provider(mock: &HetznerMock) -> HetznerDnsProvider {
    HetznerDnsProvider::new(&mock.base_url(), TOKEN).with_retry_delays(vec![Duration::ZERO; 3])
}

fn desired(rtype: RecordType, name: &str, content: &str, priority: Option<u16>) -> DesiredRecord {
    DesiredRecord {
        rtype,
        name: name.into(),
        content: content.into(),
        ttl: 300,
        priority,
        proxied: true, // Hetzner ignores/omits proxied
    }
}

#[test]
fn fqdn_and_relative_conversions_handle_apex_and_subdomains() {
    assert_eq!(to_fqdn("@", "example.com"), "example.com");
    assert_eq!(to_fqdn("mail", "example.com"), "mail.example.com");
    assert_eq!(to_fqdn("MAIL.", "Example.COM."), "mail.example.com");
    assert_eq!(to_fqdn("sub.example.com", "example.com"), "sub.example.com");

    assert_eq!(to_relative("example.com", "example.com"), "@");
    assert_eq!(to_relative("example.com.", "example.com"), "@");
    assert_eq!(to_relative("mail.example.com", "example.com"), "mail");
    assert_eq!(to_relative("_dmarc.example.com", "example.com"), "_dmarc");
}

#[tokio::test]
async fn verify_token_lists_zones_and_rejects_empty_zone_list() {
    let mock = HetznerMock::start(HetznerConfig::default()).await;
    let zones = provider(&mock).verify_token().await.unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(
        (zones[0].id.as_str(), zones[0].name.as_str()),
        ("hz1", "example.com")
    );
    assert!(mock
        .requests()
        .iter()
        .all(|r| r.auth.as_deref() == Some(TOKEN)));

    let empty = HetznerMock::start(HetznerConfig {
        zones: Vec::new(),
        ..HetznerConfig::default()
    })
    .await;
    assert!(matches!(
        provider(&empty).verify_token().await,
        Err(DnsError::MissingPermission(_))
    ));
}

#[tokio::test]
async fn error_mapping_and_secret_scrubbing() {
    let mock = HetznerMock::start(HetznerConfig::default()).await;
    let bad = HetznerDnsProvider::new(&mock.base_url(), "wrong").with_retry_delays(vec![]);
    assert_eq!(bad.verify_token().await, Err(DnsError::Unauthorized));

    mock.fail_next(1, 403);
    assert!(matches!(
        provider(&mock).list_zones().await,
        Err(DnsError::MissingPermission(_))
    ));

    mock.fail_next(1, 404);
    assert!(matches!(
        provider(&mock).list_zones().await,
        Err(DnsError::NotFound(_))
    ));

    mock.fail_next(4, 429);
    assert_eq!(
        provider(&mock).list_zones().await,
        Err(DnsError::RateLimited)
    );

    mock.fail_next_with_message(502, &format!("upstream leaked {TOKEN}"));
    let err = HetznerDnsProvider::new(&mock.base_url(), TOKEN)
        .with_retry_delays(vec![])
        .list_zones()
        .await
        .unwrap_err();
    assert!(matches!(err, DnsError::Upstream(_)), "{err:?}");
    assert!(!err.to_string().contains(TOKEN), "{err}");
    assert!(!format!("{err:?}").contains(TOKEN), "{err:?}");
    assert!(!format!("{:?}", provider(&mock)).contains(TOKEN));
}

#[tokio::test]
async fn list_records_converts_names_and_parses_mx_priority() {
    let mock = HetznerMock::start(HetznerConfig {
        records: vec![
            (
                "hz1".into(),
                json!({ "type": "A", "name": "@", "value": "203.0.113.10", "ttl": 300 }),
            ),
            (
                "hz1".into(),
                json!({ "type": "A", "name": "mail", "value": "203.0.113.11", "ttl": 600 }),
            ),
            (
                "hz1".into(),
                json!({ "type": "MX", "name": "@", "value": "10 mail.example.com", "ttl": 300 }),
            ),
            (
                "hz1".into(),
                json!({ "type": "NS", "name": "@", "value": "ns1.hetzner.de", "ttl": 86400 }),
            ),
        ],
        ..HetznerConfig::default()
    })
    .await;

    let records = provider(&mock).list_records("hz1").await.unwrap();
    assert_eq!(records.len(), 3, "NS should be skipped");
    assert_eq!(records[0].name, "example.com");
    assert_eq!(records[0].content, "203.0.113.10");
    assert!(!records[0].proxied);
    assert_eq!(records[1].name, "mail.example.com");
    assert_eq!(records[2].rtype, RecordType::Mx);
    assert_eq!(records[2].name, "example.com");
    assert_eq!(records[2].priority, Some(10));
    assert_eq!(records[2].content, "mail.example.com");
    assert!(mock
        .requests()
        .iter()
        .any(|r| r.path == "/records" && r.query == "zone_id=hz1"));
}

#[tokio::test]
async fn create_update_delete_round_trip_omits_proxied_and_formats_mx() {
    let mock = HetznerMock::start(HetznerConfig::default()).await;
    let p = provider(&mock);

    let created = p
        .create_record(
            "hz1",
            &desired(RecordType::Mx, "example.com", "mail.example.com", Some(20)),
        )
        .await
        .unwrap();
    assert_eq!(created.name, "example.com");
    assert_eq!(created.priority, Some(20));
    assert_eq!(created.content, "mail.example.com");
    assert!(!created.proxied);

    let stored = &mock.records("hz1")[0];
    assert_eq!(stored["name"], "@");
    assert_eq!(stored["value"], "20 mail.example.com");
    assert!(stored.get("proxied").is_none(), "Hetzner must omit proxied");

    let updated = p
        .update_record(
            "hz1",
            &created.id,
            &desired(RecordType::A, "app.example.com", "198.51.100.7", None),
        )
        .await
        .unwrap();
    assert_eq!(updated.name, "app.example.com");
    assert_eq!(updated.content, "198.51.100.7");
    let stored_after = &mock.records("hz1")[0];
    assert_eq!(stored_after["name"], "app");
    assert!(stored_after.get("proxied").is_none());

    p.delete_record("hz1", &created.id).await.unwrap();
    assert!(mock.records("hz1").is_empty());
}

#[tokio::test]
async fn ids_with_path_characters_are_rejected_before_any_request() {
    let mock = HetznerMock::start(HetznerConfig::default()).await;
    let p = provider(&mock);
    assert!(matches!(
        p.list_records("../zones").await,
        Err(DnsError::Invalid(_))
    ));
    assert!(matches!(
        p.delete_record("hz1", "a/b").await,
        Err(DnsError::Invalid(_))
    ));
    assert!(mock.requests().is_empty());
}

#[tokio::test]
async fn dns_service_switches_cleanly_between_cloudflare_and_hetzner() {
    let dir = tempfile::TempDir::new().unwrap();
    let cf_mock = CloudflareMock::start(MockConfig {
        token: CF_TOKEN.into(),
        ..MockConfig::default()
    })
    .await;
    let hz_mock = HetznerMock::start(HetznerConfig::default()).await;
    let cipher = CredentialCipher::load_or_create(dir.path()).unwrap();
    let db = Arc::new(DnsDatabase::new(dir.path().join("wadm.db"), cipher).unwrap());
    let dns = DnsService::with_options(
        db,
        DnsServiceOptions {
            base_url_override: Some(cf_mock.base_url()),
            hetzner_base_url_override: Some(hz_mock.base_url()),
            retry_delays: Some(vec![]),
            ..DnsServiceOptions::default()
        },
    );

    assert!(!dns.is_connected());
    assert_eq!(dns.connected_provider(), None);

    assert!(matches!(
        dns.connect_provider("unknown", "tok").await,
        Err(DnsError::NotFound(_))
    ));

    // Connect Hetzner first.
    let hz_zones = dns.connect_provider(HETZNER, TOKEN).await.unwrap();
    assert_eq!(hz_zones[0].id, "hz1");
    assert!(dns.is_connected());
    assert_eq!(dns.connected_provider(), Some(HETZNER));
    assert!(dns.is_provider_connected(HETZNER));
    assert!(!dns.is_provider_connected(CLOUDFLARE));
    let active_zones = dns.provider().await.unwrap().list_zones().await.unwrap();
    assert_eq!(active_zones[0].id, "hz1");

    // Switching to Cloudflare clears the Hetzner token.
    let cf_zones = dns.connect_provider(CLOUDFLARE, CF_TOKEN).await.unwrap();
    assert_eq!(cf_zones[0].id, "zone1");
    assert_eq!(dns.connected_provider(), Some(CLOUDFLARE));
    assert!(dns.is_provider_connected(CLOUDFLARE));
    assert!(!dns.is_provider_connected(HETZNER));

    // Switching back to Hetzner clears the Cloudflare token.
    dns.connect_provider(HETZNER, TOKEN).await.unwrap();
    assert_eq!(dns.connected_provider(), Some(HETZNER));
    assert!(!dns.is_provider_connected(CLOUDFLARE));
    assert!(dns.is_provider_connected(HETZNER));

    dns.disconnect_provider(HETZNER).unwrap();
    assert!(!dns.is_connected());
    assert_eq!(dns.connected_provider(), None);
}
