//! Post-apply checklist: are the records visible to the public DNS, and what is
//! left for the user to do by hand.

use super::planner::PlanAction;
use super::plans::{ItemState, PlanKind, StoredItem, StoredPlan};
use super::{DesiredRecord, RecordType};
use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Pending,
    Manual,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub id: String,
    pub label: String,
    pub status: CheckStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

/// Default public resolver; `WADM_DOH_BASE` overrides it (tests only).
pub const DEFAULT_DOH_BASE: &str = "https://cloudflare-dns.com/dns-query";

pub struct DohClient {
    base: String,
    http: reqwest::Client,
}

fn type_number(rtype: &str) -> u64 {
    match rtype {
        "A" => 1,
        "CNAME" => 5,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        _ => 0,
    }
}

impl DohClient {
    pub fn new(base: &str) -> Self {
        Self {
            base: base.to_string(),
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(8))
                .build()
                .unwrap_or_default(),
        }
    }

    /// Answer data of the requested type. NXDOMAIN and "no data" are `Ok(vec![])`;
    /// transport and server failures are `Err`.
    async fn query(&self, name: &str, rtype: &str) -> Result<Vec<String>, String> {
        let url = reqwest::Url::parse_with_params(&self.base, [("name", name), ("type", rtype)])
            .map_err(|e| format!("invalid resolver address: {e}"))?;
        let response = self
            .http
            .get(url)
            .header("accept", "application/dns-json")
            .send()
            .await
            .map_err(|e| format!("resolver unreachable: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("resolver answered HTTP {}", response.status()));
        }
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| format!("resolver sent an unreadable answer: {e}"))?;
        match body["Status"].as_u64() {
            Some(0) | Some(3) => {}
            other => return Err(format!("resolver reported status {other:?}")),
        }
        let wanted = type_number(rtype);
        Ok(body["Answer"]
            .as_array()
            .map(|answers| {
                answers
                    .iter()
                    .filter(|a| a["type"].as_u64() == Some(wanted))
                    .filter_map(|a| a["data"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }
}

/// The chunks of a TXT answer (`"a" "b"`) joined back into one value.
fn txt_value(data: &str) -> String {
    if !data.contains('"') {
        return data.trim().to_string();
    }
    let mut out = String::new();
    let mut in_quote = false;
    for ch in data.chars() {
        match (ch, in_quote) {
            ('"', _) => in_quote = !in_quote,
            (c, true) => out.push(c),
            _ => {}
        }
    }
    out
}

fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn answer_matches(record: &DesiredRecord, data: &str) -> bool {
    match record.rtype {
        RecordType::A => data.trim() == record.content,
        RecordType::Aaaa => match (
            data.trim().parse::<Ipv6Addr>(),
            record.content.parse::<Ipv6Addr>(),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        },
        RecordType::Cname => same_host(data.trim(), &record.content),
        RecordType::Mx => {
            let mut parts = data.split_whitespace();
            let priority = parts.next().and_then(|p| p.parse::<u16>().ok());
            let host = parts.next();
            priority == Some(record.priority.unwrap_or(10))
                && host.is_some_and(|h| same_host(h, &record.content))
        }
        RecordType::Txt => txt_value(data) == record.content,
        RecordType::Srv => {
            let got: Vec<&str> = data.split_whitespace().collect();
            let want: Vec<&str> = record.content.split_whitespace().collect();
            got.len() == 4
                && want.len() == 3
                && got[0].parse::<u16>().ok() == Some(record.priority.unwrap_or(0))
                && got[1] == want[0]
                && got[2] == want[1]
                && same_host(got[3], want[2])
        }
        RecordType::Caa => false,
    }
}

fn check(id: &str, label: &str, status: CheckStatus, fix: Option<String>) -> Check {
    Check {
        id: id.to_string(),
        label: label.to_string(),
        status,
        fix,
        link: None,
    }
}

fn is_published(item: &StoredItem) -> bool {
    matches!(
        item.state,
        ItemState::Created { .. } | ItemState::Updated { .. }
    ) || (item.item.action == PlanAction::Unchanged && item.state == ItemState::Pending)
}

async fn visibility_check(doh: &DohClient, rtype: RecordType, items: &[&StoredItem]) -> Check {
    let id = format!("records_visible:{}", rtype.as_str());
    let label = format!("{} records are visible in public DNS", rtype.as_str());
    if !items.iter().all(|i| is_published(i)) {
        return check(
            &id,
            &label,
            CheckStatus::Pending,
            Some("These records have not been created yet. Apply the changes first.".into()),
        );
    }
    let mut missing = false;
    for item in items {
        let d = &item.item.desired;
        match doh.query(&d.name, rtype.as_str()).await {
            Err(_) => {
                return check(
                    &id,
                    &label,
                    CheckStatus::Warn,
                    Some("Could not reach the public DNS resolver to check. This is not a problem with your records; try again later.".into()),
                )
            }
            Ok(answers) => {
                if !answers.iter().any(|a| answer_matches(d, a)) {
                    missing = true;
                }
            }
        }
    }
    if missing {
        check(
            &id,
            &label,
            CheckStatus::Pending,
            Some(
                "DNS changes can take a few minutes to spread. Wait a bit and check again.".into(),
            ),
        )
    } else {
        check(&id, &label, CheckStatus::Ok, None)
    }
}

fn reverse_name(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

async fn ptr_check(doh: &DohClient, ip: Ipv4Addr, mail_host: &str) -> Check {
    let (id, label) = (
        "ptr_matches",
        "Reverse DNS (PTR) of the server matches the mail host",
    );
    match doh.query(&reverse_name(ip), "PTR").await {
        Err(_) => check(
            id,
            label,
            CheckStatus::Warn,
            Some("Could not reach the public DNS resolver to check this. Try again later.".into()),
        ),
        Ok(answers) if answers.iter().any(|a| same_host(a.trim(), mail_host)) => {
            check(id, label, CheckStatus::Ok, None)
        }
        Ok(answers) => {
            let current = answers
                .first()
                .map(|a| {
                    format!(
                        " It currently points to {}.",
                        a.trim().trim_end_matches('.')
                    )
                })
                .unwrap_or_default();
            check(
                id,
                label,
                CheckStatus::Manual,
                Some(format!(
                    "Ask your hosting provider to set the reverse DNS (PTR) of {ip} to {mail_host}.{current} Without it, large mail providers may reject your mail."
                )),
            )
        }
    }
}

pub async fn run_checks(doh: &DohClient, plan: &StoredPlan) -> Vec<Check> {
    let mut types: Vec<RecordType> = Vec::new();
    for item in &plan.items {
        let t = item.item.desired.rtype;
        if !types.contains(&t) {
            types.push(t);
        }
    }
    let mut checks = Vec::new();
    for rtype in types {
        let items: Vec<&StoredItem> = plan
            .items
            .iter()
            .filter(|i| i.item.desired.rtype == rtype)
            .collect();
        checks.push(visibility_check(doh, rtype, &items).await);
    }

    if plan.kind == PlanKind::Mail {
        let ip = plan.items.iter().find_map(|i| {
            let d = &i.item.desired;
            (d.rtype == RecordType::A)
                .then(|| d.content.parse::<Ipv4Addr>().ok())
                .flatten()
        });
        let mail_host = plan.items.iter().find_map(|i| {
            let d = &i.item.desired;
            (d.rtype == RecordType::Mx).then(|| d.content.clone())
        });
        if let (Some(ip), Some(host)) = (ip, mail_host) {
            checks.push(ptr_check(doh, ip, &host).await);
        }
        checks.push(check(
            "port25_hint",
            "Outgoing mail (port 25) is allowed by your hosting provider",
            CheckStatus::Manual,
            Some("Some hosting providers block outgoing port 25 by default. If your mail does not arrive, ask the provider to open it.".into()),
        ));
        let mut webmail = check("webmail_link", "Open webmail", CheckStatus::Manual, None);
        webmail.link = Some("/apps/mailserver/".into());
        checks.push(webmail);
    }
    checks
}
