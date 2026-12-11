//! Cloudflare v4 REST implementation of [`DnsProvider`].
//!
//! Token verification deliberately uses `GET /zones` instead of
//! `/user/tokens/verify`: the latter does not work for account-owned tokens.

use super::{DesiredRecord, DnsError, DnsProvider, DnsRecord, RecordType, Zone, MANAGED_COMMENT};
use async_trait::async_trait;
use reqwest::Method;
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

const DEFAULT_BASE_URL: &str = "https://api.cloudflare.com/client/v4";
const MAX_RETRY_AFTER: Duration = Duration::from_secs(5);
const EDIT_PERMISSION_HINT: &str =
    "Zone \u{2192} DNS \u{2192} Edit (and Zone \u{2192} Zone \u{2192} Read) for the domain";

pub struct CloudflareProvider {
    client: reqwest::Client,
    base: String,
    token: String,
    retry_delays: Vec<Duration>,
}

impl std::fmt::Debug for CloudflareProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CloudflareProvider([REDACTED])")
    }
}

impl CloudflareProvider {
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

    /// `https://api.cloudflare.com/client/v4`, or `WADM_CLOUDFLARE_API_BASE`
    /// (test-only override, read once at first use).
    pub fn default_base_url() -> String {
        static BASE: OnceLock<String> = OnceLock::new();
        BASE.get_or_init(|| {
            std::env::var("WADM_CLOUDFLARE_API_BASE")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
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

    /// Sends one API call with bounded retries. 429 is always retried (the
    /// request was not processed); 5xx and network errors only for `idempotent`
    /// calls, so a write is never repeated after an ambiguous failure.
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
                .bearer_auth(&self.token);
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
            if (200..300).contains(&status) && json["success"].as_bool().unwrap_or(true) {
                return Ok(json);
            }
            let message = json["errors"]
                .get(0)
                .and_then(|e| e["message"].as_str())
                .map_or_else(|| format!("HTTP {status}"), |m| self.scrub(m));
            return Err(match status {
                401 => DnsError::Unauthorized,
                403 => DnsError::MissingPermission(EDIT_PERMISSION_HINT.to_string()),
                404 => DnsError::NotFound(message),
                400 | 409 | 422 => DnsError::Invalid(message),
                _ => DnsError::Upstream(message),
            });
        }
    }

    async fn all_zones(&self) -> Result<Vec<(Zone, bool)>, DnsError> {
        let mut out = Vec::new();
        let mut page = 1u32;
        loop {
            let json = self
                .call(
                    Method::GET,
                    &format!("/zones?per_page=50&page={page}"),
                    None,
                    true,
                )
                .await?;
            let items = json["result"].as_array().cloned().unwrap_or_default();
            for z in &items {
                let (Some(id), Some(name)) = (z["id"].as_str(), z["name"].as_str()) else {
                    continue;
                };
                // Without a `permissions` field editability is unknown; assume it
                // and let a write report `MissingPermission` if it is wrong.
                let editable = z["permissions"].as_array().is_none_or(|perms| {
                    perms
                        .iter()
                        .any(|p| p.as_str().is_some_and(|s| s.contains("dns_records:edit")))
                });
                out.push((
                    Zone {
                        id: id.to_string(),
                        name: name.to_ascii_lowercase(),
                    },
                    editable,
                ));
            }
            let total = json["result_info"]["total_pages"].as_u64().unwrap_or(1);
            if items.is_empty() || u64::from(page) >= total {
                return Ok(out);
            }
            page += 1;
        }
    }
}

/// Cloudflare takes TXT content over 255 chars as quoted 255-char chunks.
pub fn format_txt_content(content: &str) -> String {
    if content.len() <= 255 {
        return content.to_string();
    }
    let mut chunks = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let mut cut = rest.len().min(255);
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        let (head, tail) = rest.split_at(cut);
        chunks.push(format!("\"{head}\""));
        rest = tail;
    }
    chunks.join(" ")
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

fn record_body(r: &DesiredRecord) -> Result<Value, DnsError> {
    let mut body = json!({
        "type": r.rtype.as_str(),
        "name": r.name,
        "ttl": r.ttl,
        "comment": MANAGED_COMMENT,
    });
    match r.rtype {
        RecordType::Txt => body["content"] = json!(format_txt_content(&r.content)),
        RecordType::Srv => {
            let parts: Vec<&str> = r.content.split_whitespace().collect();
            let [weight, port, target] = parts.as_slice() else {
                return Err(DnsError::Invalid(
                    "SRV content must be 'weight port target'".to_string(),
                ));
            };
            let num = |v: &str| {
                v.parse::<u32>()
                    .map_err(|_| DnsError::Invalid("SRV weight/port must be numbers".to_string()))
            };
            body["data"] = json!({
                "priority": r.priority.unwrap_or(0),
                "weight": num(weight)?,
                "port": num(port)?,
                "target": target,
            });
        }
        _ => body["content"] = json!(r.content),
    }
    if matches!(r.rtype, RecordType::Mx) {
        body["priority"] = json!(r.priority.unwrap_or(10));
    }
    if matches!(
        r.rtype,
        RecordType::A | RecordType::Aaaa | RecordType::Cname
    ) {
        body["proxied"] = json!(r.proxied);
    }
    Ok(body)
}

fn parse_record(v: &Value) -> Option<DnsRecord> {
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
    let priority = v["priority"]
        .as_u64()
        .or_else(|| v["data"]["priority"].as_u64())
        .and_then(|p| u16::try_from(p).ok());
    let content = match (rtype, v["content"].as_str()) {
        (_, Some(c)) => c.to_string(),
        (RecordType::Srv, None) => format!(
            "{} {} {}",
            v["data"]["weight"].as_u64().unwrap_or(0),
            v["data"]["port"].as_u64().unwrap_or(0),
            v["data"]["target"].as_str().unwrap_or("")
        ),
        _ => String::new(),
    };
    Some(DnsRecord {
        id: v["id"].as_str()?.to_string(),
        rtype,
        name: v["name"].as_str()?.to_ascii_lowercase(),
        content,
        ttl: u32::try_from(v["ttl"].as_u64().unwrap_or(1)).unwrap_or(1),
        priority,
        proxied: v["proxied"].as_bool().unwrap_or(false),
        managed: v["comment"].as_str() == Some(MANAGED_COMMENT),
    })
}

#[async_trait]
impl DnsProvider for CloudflareProvider {
    async fn verify_token(&self) -> Result<Vec<Zone>, DnsError> {
        let zones = self.all_zones().await?;
        if zones.is_empty() {
            return Err(DnsError::MissingPermission(
                "Zone \u{2192} Zone \u{2192} Read for at least one domain".to_string(),
            ));
        }
        let editable: Vec<Zone> = zones
            .into_iter()
            .filter_map(|(z, ok)| ok.then_some(z))
            .collect();
        if editable.is_empty() {
            return Err(DnsError::MissingPermission(
                EDIT_PERMISSION_HINT.to_string(),
            ));
        }
        Ok(editable)
    }

    async fn list_zones(&self) -> Result<Vec<Zone>, DnsError> {
        Ok(self
            .all_zones()
            .await?
            .into_iter()
            .filter_map(|(z, ok)| ok.then_some(z))
            .collect())
    }

    async fn list_records(&self, zone_id: &str) -> Result<Vec<DnsRecord>, DnsError> {
        check_ids(&[zone_id])?;
        let mut out = Vec::new();
        let mut page = 1u32;
        loop {
            let json = self
                .call(
                    Method::GET,
                    &format!("/zones/{zone_id}/dns_records?per_page=100&page={page}"),
                    None,
                    true,
                )
                .await?;
            let items = json["result"].as_array().cloned().unwrap_or_default();
            out.extend(items.iter().filter_map(parse_record));
            let total = json["result_info"]["total_pages"].as_u64().unwrap_or(1);
            if items.is_empty() || u64::from(page) >= total {
                return Ok(out);
            }
            page += 1;
        }
    }

    async fn create_record(&self, zone_id: &str, r: &DesiredRecord) -> Result<DnsRecord, DnsError> {
        check_ids(&[zone_id])?;
        let body = record_body(r)?;
        let json = self
            .call(
                Method::POST,
                &format!("/zones/{zone_id}/dns_records"),
                Some(&body),
                false,
            )
            .await?;
        parse_record(&json["result"])
            .ok_or_else(|| DnsError::Upstream("unexpected response while creating a record".into()))
    }

    async fn update_record(
        &self,
        zone_id: &str,
        record_id: &str,
        r: &DesiredRecord,
    ) -> Result<DnsRecord, DnsError> {
        check_ids(&[zone_id, record_id])?;
        let body = record_body(r)?;
        let json = self
            .call(
                Method::PUT,
                &format!("/zones/{zone_id}/dns_records/{record_id}"),
                Some(&body),
                true,
            )
            .await?;
        parse_record(&json["result"])
            .ok_or_else(|| DnsError::Upstream("unexpected response while updating a record".into()))
    }

    async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), DnsError> {
        check_ids(&[zone_id, record_id])?;
        self.call(
            Method::DELETE,
            &format!("/zones/{zone_id}/dns_records/{record_id}"),
            None,
            true,
        )
        .await
        .map(|_| ())
    }
}
