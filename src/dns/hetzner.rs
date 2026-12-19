//! Hetzner DNS API v1 implementation of [`DnsProvider`].
//!
//! Authenticates with `Auth-API-Token` against `https://dns.hetzner.com/api/v1`
//! (or `WADM_HETZNER_DNS_API_BASE` for local testing).

use super::{DesiredRecord, DnsError, DnsProvider, DnsRecord, RecordType, Zone, DEFAULT_TTL};
use async_trait::async_trait;
use reqwest::Method;
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

pub const HETZNER_DEFAULT_API_BASE: &str = "https://dns.hetzner.com/api/v1";
const MAX_RETRY_AFTER: Duration = Duration::from_secs(5);
const EDIT_PERMISSION_HINT: &str = "Hetzner DNS zone read/edit access for the domain";

pub struct HetznerDnsProvider {
    client: reqwest::Client,
    base: String,
    token: String,
    retry_delays: Vec<Duration>,
}

impl std::fmt::Debug for HetznerDnsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HetznerDnsProvider([REDACTED])")
    }
}

impl HetznerDnsProvider {
    pub fn new(base_url: &str, token: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_default();
        Self {
            client,
            base: base_url.trim_end_matches('/').to_string(),
            token: token.trim().to_string(),
            retry_delays: vec![
                Duration::from_millis(250),
                Duration::from_secs(1),
                Duration::from_secs(3),
            ],
        }
    }

    /// Overrides the retry back-off schedule (tests use zero delays).
    #[must_use]
    pub fn with_retry_delays(mut self, delays: Vec<Duration>) -> Self {
        self.retry_delays = delays;
        self
    }

    /// `https://dns.hetzner.com/api/v1`, or `WADM_HETZNER_DNS_API_BASE`
    /// (test-only override, read once at first use).
    pub fn default_base_url() -> String {
        static BASE: OnceLock<String> = OnceLock::new();
        BASE.get_or_init(|| {
            std::env::var("WADM_HETZNER_DNS_API_BASE")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| HETZNER_DEFAULT_API_BASE.to_string())
        })
        .clone()
    }

    fn scrub(&self, text: &str) -> String {
        if self.token.is_empty() {
            text.to_string()
        } else {
            text.replace(&self.token, "[redacted]")
        }
    }

    async fn call(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
        idempotent: bool,
    ) -> Result<Value, DnsError> {
        let url = format!("{}{}", self.base, path_and_query);
        let mut attempt = 0usize;
        loop {
            let mut req = self
                .client
                .request(method.clone(), &url)
                .header("Auth-API-Token", &self.token);
            if let Some(b) = body {
                req = req.json(b);
            }
            let can_retry = attempt < self.retry_delays.len();
            let delay = self.retry_delays.get(attempt).copied().unwrap_or_default();
            attempt += 1;

            let resp = match req.send().await {
                Ok(r) => r,
                Err(_) if idempotent && can_retry => {
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Err(_) => {
                    return Err(DnsError::Upstream(
                        "could not reach the DNS provider".to_string(),
                    ))
                }
            };
            let status = resp.status().as_u16();
            if status == 429 {
                if can_retry {
                    let wait = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                        .map_or(delay, |s| Duration::from_secs(s).min(MAX_RETRY_AFTER));
                    tokio::time::sleep(wait.max(delay)).await;
                    continue;
                }
                return Err(DnsError::RateLimited);
            }
            if status >= 500 && idempotent && can_retry {
                tokio::time::sleep(delay).await;
                continue;
            }

            let text = resp.text().await.unwrap_or_default();
            let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            if (200..300).contains(&status) {
                return Ok(json);
            }
            let message = json["error"]["message"]
                .as_str()
                .or_else(|| json["message"].as_str())
                .map_or_else(|| format!("HTTP {status}"), |m| self.scrub(m));
            return Err(match status {
                401 => DnsError::Unauthorized,
                403 => DnsError::MissingPermission(EDIT_PERMISSION_HINT.to_string()),
                404 => DnsError::NotFound(message),
                _ => DnsError::Upstream(message),
            });
        }
    }

    async fn fetch_zones(&self) -> Result<Vec<Zone>, DnsError> {
        let mut out = Vec::new();
        let mut page = 1u32;
        loop {
            let path = if page == 1 {
                "/zones".to_string()
            } else {
                format!("/zones?page={page}")
            };
            let json = self.call(Method::GET, &path, None, true).await?;
            let items = json["zones"].as_array().cloned().unwrap_or_default();
            for z in &items {
                let (Some(id), Some(name)) = (z["id"].as_str(), z["name"].as_str()) else {
                    continue;
                };
                out.push(Zone {
                    id: id.to_string(),
                    name: name.trim_end_matches('.').to_ascii_lowercase(),
                });
            }
            let last_page = json["meta"]["pagination"]["last_page"]
                .as_u64()
                .unwrap_or(1);
            if items.is_empty() || u64::from(page) >= last_page {
                return Ok(out);
            }
            page += 1;
        }
    }

    async fn zone_name(&self, zone_id: &str) -> Result<String, DnsError> {
        let json = self
            .call(Method::GET, &format!("/zones/{zone_id}"), None, true)
            .await?;
        if let Some(name) = json["zone"]["name"]
            .as_str()
            .or_else(|| json["name"].as_str())
        {
            return Ok(name.trim_end_matches('.').to_ascii_lowercase());
        }
        self.fetch_zones()
            .await?
            .into_iter()
            .find(|z| z.id == zone_id)
            .map(|z| z.name)
            .ok_or_else(|| DnsError::NotFound(format!("zone '{zone_id}'")))
    }
}

fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_ids(ids: &[&str]) -> Result<(), DnsError> {
    if ids.iter().all(|id| is_safe_id(id)) {
        Ok(())
    } else {
        Err(DnsError::Invalid("malformed identifier".to_string()))
    }
}

/// Converts a Hetzner relative record name (`@`, `www`) to a normalized FQDN.
pub fn to_fqdn(relative: &str, zone_name: &str) -> String {
    let zone = zone_name.trim().trim_end_matches('.').to_ascii_lowercase();
    let rel = relative.trim().trim_end_matches('.').to_ascii_lowercase();
    if rel.is_empty() || rel == "@" {
        return zone;
    }
    if rel == zone || rel.ends_with(&format!(".{zone}")) {
        return rel;
    }
    format!("{rel}.{zone}")
}

/// Converts a normalized FQDN back to a Hetzner relative record name (`@` or prefix).
pub fn to_relative(fqdn: &str, zone_name: &str) -> String {
    let zone = zone_name.trim().trim_end_matches('.').to_ascii_lowercase();
    let name = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name == "@" || name == zone {
        return "@".to_string();
    }
    if let Some(prefix) = name.strip_suffix(&format!(".{zone}")) {
        if !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    name
}

fn format_value(r: &DesiredRecord) -> String {
    match r.rtype {
        RecordType::Mx => format!("{} {}", r.priority.unwrap_or(10), r.content.trim()),
        RecordType::Srv => format!("{} {}", r.priority.unwrap_or(0), r.content.trim()),
        _ => r.content.clone(),
    }
}

fn parse_mx_value(raw: &str) -> (Option<u16>, String) {
    let trimmed = raw.trim();
    if let Some((first, rest)) = trimmed.split_once(char::is_whitespace) {
        if let Ok(prio) = first.parse::<u16>() {
            return (Some(prio), rest.trim().to_string());
        }
    }
    (None, trimmed.to_string())
}

fn parse_srv_value(raw: &str) -> (Option<u16>, String) {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() == 4 {
        if let Ok(prio) = parts[0].parse::<u16>() {
            return (Some(prio), parts[1..].join(" "));
        }
    }
    (None, trimmed.to_string())
}

fn record_body(zone_id: &str, zone_name: &str, r: &DesiredRecord) -> Value {
    json!({
        "zone_id": zone_id,
        "type": r.rtype.as_str(),
        "name": to_relative(&r.name, zone_name),
        "value": format_value(r),
        "ttl": r.ttl,
    })
}

fn parse_record(v: &Value, zone_name: &str) -> Option<DnsRecord> {
    let rtype = match v["type"].as_str()? {
        "A" => RecordType::A,
        "AAAA" => RecordType::Aaaa,
        "CNAME" => RecordType::Cname,
        "MX" => RecordType::Mx,
        "TXT" => RecordType::Txt,
        "SRV" => RecordType::Srv,
        "CAA" => RecordType::Caa,
        _ => return None,
    };
    let raw_value = v["value"].as_str().unwrap_or("");
    let (priority, content) = match rtype {
        RecordType::Mx => parse_mx_value(raw_value),
        RecordType::Srv => parse_srv_value(raw_value),
        _ => (None, raw_value.to_string()),
    };
    let ttl = v["ttl"]
        .as_u64()
        .and_then(|t| u32::try_from(t).ok())
        .unwrap_or(DEFAULT_TTL);
    Some(DnsRecord {
        id: v["id"].as_str()?.to_string(),
        rtype,
        name: to_fqdn(v["name"].as_str()?, zone_name),
        content,
        ttl,
        priority,
        proxied: false,
        managed: false,
    })
}

#[async_trait]
impl DnsProvider for HetznerDnsProvider {
    async fn verify_token(&self) -> Result<Vec<Zone>, DnsError> {
        let zones = self.fetch_zones().await?;
        if zones.is_empty() {
            return Err(DnsError::MissingPermission(
                "access to at least one DNS zone in Hetzner DNS".to_string(),
            ));
        }
        Ok(zones)
    }

    async fn list_zones(&self) -> Result<Vec<Zone>, DnsError> {
        self.fetch_zones().await
    }

    async fn list_records(&self, zone_id: &str) -> Result<Vec<DnsRecord>, DnsError> {
        check_ids(&[zone_id])?;
        let zone_name = self.zone_name(zone_id).await?;
        let mut out = Vec::new();
        let mut page = 1u32;
        loop {
            let path = if page == 1 {
                format!("/records?zone_id={zone_id}")
            } else {
                format!("/records?zone_id={zone_id}&page={page}")
            };
            let json = self.call(Method::GET, &path, None, true).await?;
            let items = json["records"].as_array().cloned().unwrap_or_default();
            out.extend(items.iter().filter_map(|v| parse_record(v, &zone_name)));
            let last_page = json["meta"]["pagination"]["last_page"]
                .as_u64()
                .unwrap_or(1);
            if items.is_empty() || u64::from(page) >= last_page {
                return Ok(out);
            }
            page += 1;
        }
    }

    async fn create_record(&self, zone_id: &str, r: &DesiredRecord) -> Result<DnsRecord, DnsError> {
        check_ids(&[zone_id])?;
        let zone_name = self.zone_name(zone_id).await?;
        let body = record_body(zone_id, &zone_name, r);
        let json = self
            .call(Method::POST, "/records", Some(&body), false)
            .await?;
        parse_record(&json["record"], &zone_name)
            .ok_or_else(|| DnsError::Upstream("unexpected response while creating a record".into()))
    }

    async fn update_record(
        &self,
        zone_id: &str,
        record_id: &str,
        r: &DesiredRecord,
    ) -> Result<DnsRecord, DnsError> {
        check_ids(&[zone_id, record_id])?;
        let zone_name = self.zone_name(zone_id).await?;
        let body = record_body(zone_id, &zone_name, r);
        let json = self
            .call(
                Method::PUT,
                &format!("/records/{record_id}"),
                Some(&body),
                true,
            )
            .await?;
        parse_record(&json["record"], &zone_name)
            .ok_or_else(|| DnsError::Upstream("unexpected response while updating a record".into()))
    }

    async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), DnsError> {
        check_ids(&[zone_id, record_id])?;
        self.call(Method::DELETE, &format!("/records/{record_id}"), None, true)
            .await
            .map(|_| ())
    }
}
