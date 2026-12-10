#[path = "support/cloudflare_mock.rs"]
mod cloudflare_mock;

use cloudflare_mock::{CloudflareMock, MockConfig};
use serde_json::json;
use std::time::Duration;
use wadm::dns::cloudflare::{format_txt_content, CloudflareProvider};
use wadm::dns::{DesiredRecord, DnsError, DnsProvider, RecordType};

const TOKEN: &str = "tok-SECRET-123";

fn config() -> MockConfig {
    MockConfig {
        token: TOKEN.into(),
        ..MockConfig::default()
    }
}

fn provider(mock: &CloudflareMock) -> CloudflareProvider {
    CloudflareProvider::new(&mock.base_url(), TOKEN).with_retry_delays(vec![Duration::ZERO; 3])
}

fn desired(rtype: RecordType, name: &str, content: &str) -> DesiredRecord {
    DesiredRecord {
        rtype,
        name: name.into(),
        content: content.into(),
        ttl: 300,
        priority: None,
        proxied: false,
    }
}

#[tokio::test]
async fn verify_token_lists_editable_zones() {
    let mock = CloudflareMock::start(config()).await;
    let zones = provider(&mock).verify_token().await.unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(
        (zones[0].id.as_str(), zones[0].name.as_str()),
        ("zone1", "example.com")
    );
}

#[tokio::test]
async fn verify_token_without_edit_permission_returns_missing_permission() {
    let mock = CloudflareMock::start(MockConfig {
        can_edit: false,
        ..config()
    })
    .await;
    match provider(&mock).verify_token().await {
        Err(DnsError::MissingPermission(msg)) => {
            assert!(msg.contains("DNS") && msg.contains("Edit"), "{msg}");
        }
        other => panic!("expected MissingPermission, got {other:?}"),
    }
}

#[tokio::test]
async fn wrong_token_returns_unauthorized() {
    let mock = CloudflareMock::start(config()).await;
    let p = CloudflareProvider::new(&mock.base_url(), "nope").with_retry_delays(vec![]);
    assert_eq!(p.verify_token().await, Err(DnsError::Unauthorized));
}

#[tokio::test]
async fn create_update_delete_round_trip_sets_managed_comment() {
    let mock = CloudflareMock::start(config()).await;
    let p = provider(&mock);
    let created = p
        .create_record(
            "zone1",
            &desired(RecordType::A, "mail.example.com", "203.0.113.5"),
        )
        .await
        .unwrap();
    assert!(created.managed);
    assert_eq!(mock.records("zone1")[0]["comment"], "managed by wadm");
    assert_eq!(mock.records("zone1")[0]["proxied"], false);

    let updated = p
        .update_record(
            "zone1",
            &created.id,
            &desired(RecordType::A, "mail.example.com", "203.0.113.9"),
        )
        .await
        .unwrap();
    assert_eq!(updated.content, "203.0.113.9");
    assert_eq!(mock.records("zone1")[0]["content"], "203.0.113.9");

    p.delete_record("zone1", &created.id).await.unwrap();
    assert!(mock.records("zone1").is_empty());
}

#[tokio::test]
async fn list_records_reports_managed_flag_and_follows_pages() {
    let mut cfg = config();
    cfg.page_size = 2;
    for i in 0..5 {
        let mut rec = json!({"type":"A","name":format!("h{i}.example.com"),"content":"203.0.113.1","ttl":300,"proxied":false});
        if i == 3 {
            rec["comment"] = json!("managed by wadm");
        }
        cfg.records.push(("zone1".into(), rec));
    }
    // A record type WADM does not model is skipped, not an error.
    cfg.records.push((
        "zone1".into(),
        json!({"type":"NS","name":"example.com","content":"ns1.x.net","ttl":1}),
    ));
    let mock = CloudflareMock::start(cfg).await;
    let records = provider(&mock).list_records("zone1").await.unwrap();
    assert_eq!(records.len(), 5);
    let managed: Vec<_> = records
        .iter()
        .filter(|r| r.managed)
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(managed, ["h3.example.com"]);
}

#[tokio::test]
async fn txt_over_255_chars_is_sent_as_quoted_chunks_and_proxied_only_for_address_types() {
    let long = format!("v=DKIM1; k=rsa; p={}", "A".repeat(300));
    let mock = CloudflareMock::start(config()).await;
    let p = provider(&mock);
    p.create_record(
        "zone1",
        &desired(RecordType::Txt, "mail._domainkey.example.com", &long),
    )
    .await
    .unwrap();
    let requests = mock.requests();
    let body = &requests.last().unwrap().body;
    assert_eq!(body["content"], format_txt_content(&long));
    assert!(
        body.get("proxied").is_none(),
        "TXT must not carry `proxied`"
    );
    let chunks: Vec<&str> = body["content"].as_str().unwrap().split("\" \"").collect();
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].trim_start_matches('"').len(), 255);
    assert_eq!(format_txt_content("v=spf1 mx -all"), "v=spf1 mx -all");
}

#[tokio::test]
async fn srv_records_are_sent_with_structured_data() {
    let mock = CloudflareMock::start(config()).await;
    let mut srv = desired(
        RecordType::Srv,
        "_submission._tcp.example.com",
        "1 587 mail.example.com",
    );
    srv.priority = Some(0);
    provider(&mock).create_record("zone1", &srv).await.unwrap();
    let requests = mock.requests();
    let body = &requests.last().unwrap().body;
    assert_eq!(body["data"]["priority"], 0);
    assert_eq!(body["data"]["weight"], 1);
    assert_eq!(body["data"]["port"], 587);
    assert_eq!(body["data"]["target"], "mail.example.com");
}

#[tokio::test]
async fn rate_limit_429_returns_rate_limited_after_bounded_retries() {
    let mock = CloudflareMock::start(config()).await;
    mock.fail_next(10, 429);
    assert_eq!(
        provider(&mock).list_zones().await,
        Err(DnsError::RateLimited)
    );
    assert_eq!(mock.requests().len(), 4, "1 attempt + 3 retries");
}

#[tokio::test]
async fn transient_500_is_retried_for_reads_then_succeeds() {
    let mock = CloudflareMock::start(config()).await;
    mock.fail_next(1, 500);
    assert_eq!(provider(&mock).list_zones().await.unwrap().len(), 1);
    assert_eq!(mock.requests().len(), 2);
}

#[tokio::test]
async fn write_hit_by_500_is_not_retried_to_avoid_duplicate_records() {
    let mock = CloudflareMock::start(config()).await;
    mock.fail_next(1, 500);
    let r = provider(&mock)
        .create_record(
            "zone1",
            &desired(RecordType::A, "mail.example.com", "203.0.113.5"),
        )
        .await;
    assert!(matches!(r, Err(DnsError::Upstream(_))), "{r:?}");
    assert_eq!(mock.requests().len(), 1);
}

#[tokio::test]
async fn write_without_permission_maps_403_to_missing_permission() {
    let mock = CloudflareMock::start(MockConfig {
        can_edit: false,
        ..config()
    })
    .await;
    let r = provider(&mock)
        .create_record(
            "zone1",
            &desired(RecordType::A, "mail.example.com", "203.0.113.5"),
        )
        .await;
    assert!(matches!(r, Err(DnsError::MissingPermission(_))), "{r:?}");
}

#[tokio::test]
async fn error_text_and_debug_output_never_contain_the_token() {
    let mock = CloudflareMock::start(config()).await;
    mock.fail_next_with_message(400, &format!("bad request from Bearer {TOKEN}"));
    let err = provider(&mock).list_zones().await.unwrap_err();
    assert!(!err.to_string().contains(TOKEN), "{err}");
    assert!(!format!("{err:?}").contains(TOKEN), "{err:?}");
    assert!(!format!("{:?}", provider(&mock)).contains(TOKEN));
    // The token is only ever sent in the Authorization header.
    assert!(mock
        .requests()
        .iter()
        .all(|r| r.auth.as_deref() == Some(&format!("Bearer {TOKEN}"))));
}

#[tokio::test]
async fn ids_with_path_characters_are_rejected_before_any_request() {
    let mock = CloudflareMock::start(config()).await;
    let p = provider(&mock);
    assert!(matches!(
        p.list_records("../zones").await,
        Err(DnsError::Invalid(_))
    ));
    assert!(matches!(
        p.delete_record("zone1", "a/b").await,
        Err(DnsError::Invalid(_))
    ));
    assert!(mock.requests().is_empty());
}
