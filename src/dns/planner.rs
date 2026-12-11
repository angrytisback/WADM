//! Pure diff between desired records and what a zone already contains.

use super::{in_zone, normalize_name, DesiredRecord, DnsError, DnsRecord, RecordType};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanAction {
    Create,
    Unchanged,
    /// A different record already occupies this spot; applying needs consent.
    Conflict {
        existing: Vec<DnsRecord>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    /// Position of the record in the desired list; stable item id.
    pub index: u32,
    pub desired: DesiredRecord,
    pub action: PlanAction,
}

/// The unquoted value of a TXT record; chunked `"a" "b"` content is joined.
fn txt_value(content: &str) -> String {
    let trimmed = content.trim();
    if !trimmed.starts_with('"') {
        return trimmed.to_string();
    }
    let mut out = String::new();
    let mut in_quotes = false;
    for ch in trimmed.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if in_quotes {
            out.push(ch);
        }
    }
    out
}

fn host_value(content: &str) -> String {
    content.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn same_content(desired: &DesiredRecord, existing: &DnsRecord) -> bool {
    match desired.rtype {
        RecordType::Txt => txt_value(&desired.content) == txt_value(&existing.content),
        RecordType::Cname => host_value(&desired.content) == host_value(&existing.content),
        RecordType::Mx => {
            host_value(&desired.content) == host_value(&existing.content)
                && desired.priority == existing.priority
        }
        RecordType::Srv => {
            desired.priority == existing.priority
                && host_value(&desired.content) == host_value(&existing.content)
        }
        _ => desired
            .content
            .trim()
            .eq_ignore_ascii_case(existing.content.trim()),
    }
}

/// TXT kinds of which a name may carry only one (a second SPF record breaks SPF).
fn exclusive_txt_kind(name: &str, content: &str) -> Option<&'static str> {
    let value = txt_value(content).to_ascii_lowercase();
    if name.contains("._domainkey.") {
        Some("dkim")
    } else if value.starts_with("v=spf1") {
        Some("spf")
    } else if value.starts_with("v=dmarc1") {
        Some("dmarc")
    } else {
        None
    }
}

fn plan_one(d: &DesiredRecord, at_name: &[&DnsRecord]) -> PlanAction {
    let conflict = |records: Vec<&DnsRecord>| PlanAction::Conflict {
        existing: records.into_iter().cloned().collect(),
    };

    // A CNAME cannot coexist with any other record at its name.
    if d.rtype == RecordType::Cname {
        let others: Vec<&DnsRecord> = at_name.to_vec();
        if others
            .iter()
            .any(|r| r.rtype != RecordType::Cname || !same_content(d, r))
        {
            return conflict(others);
        }
        return if others.is_empty() {
            PlanAction::Create
        } else {
            PlanAction::Unchanged
        };
    }
    let cnames: Vec<&DnsRecord> = at_name
        .iter()
        .copied()
        .filter(|r| r.rtype == RecordType::Cname)
        .collect();
    if !cnames.is_empty() {
        return conflict(cnames);
    }

    let same_kind: Vec<&DnsRecord> = if d.rtype == RecordType::Txt {
        match exclusive_txt_kind(&d.name, &d.content) {
            Some(kind) => at_name
                .iter()
                .copied()
                .filter(|r| {
                    r.rtype == RecordType::Txt
                        && (kind == "dkim" || exclusive_txt_kind(&r.name, &r.content) == Some(kind))
                })
                .collect(),
            None => {
                let exact = at_name
                    .iter()
                    .any(|r| r.rtype == RecordType::Txt && same_content(d, r));
                return if exact {
                    PlanAction::Unchanged
                } else {
                    PlanAction::Create
                };
            }
        }
    } else {
        at_name
            .iter()
            .copied()
            .filter(|r| r.rtype == d.rtype)
            .collect()
    };

    match same_kind.as_slice() {
        [] => PlanAction::Create,
        [only] if same_content(d, only) => PlanAction::Unchanged,
        _ if d.rtype != RecordType::Txt && same_kind.iter().any(|r| same_content(d, r)) => {
            PlanAction::Unchanged
        }
        _ => conflict(same_kind),
    }
}

/// Diffs `desired` against `existing` for one zone. Every desired name must lie
/// inside `zone`; names are normalized before comparison.
pub fn plan(
    zone: &str,
    desired: &[DesiredRecord],
    existing: &[DnsRecord],
) -> Result<Vec<PlanItem>, DnsError> {
    let zone = normalize_name(zone)?;
    let existing: Vec<DnsRecord> = existing
        .iter()
        .map(|r| DnsRecord {
            name: normalize_name(&r.name).unwrap_or_else(|_| r.name.to_ascii_lowercase()),
            ..r.clone()
        })
        .collect();

    let mut items = Vec::with_capacity(desired.len());
    for (index, d) in desired.iter().enumerate() {
        let name = normalize_name(&d.name)?;
        if !in_zone(&name, &zone) {
            return Err(DnsError::Invalid(format!(
                "'{name}' is outside the zone '{zone}'"
            )));
        }
        let d = DesiredRecord { name, ..d.clone() };
        let at_name: Vec<&DnsRecord> = existing.iter().filter(|r| r.name == d.name).collect();
        items.push(PlanItem {
            index: u32::try_from(index)
                .map_err(|_| DnsError::Invalid("too many records".into()))?,
            action: plan_one(&d, &at_name),
            desired: d,
        });
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{in_zone, normalize_name, RecordType};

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

    fn existing(id: &str, rtype: RecordType, name: &str, content: &str) -> DnsRecord {
        DnsRecord {
            id: id.into(),
            rtype,
            name: name.into(),
            content: content.into(),
            ttl: 300,
            priority: None,
            proxied: false,
            managed: false,
        }
    }

    #[test]
    fn normalize_lowercases_strips_dot_and_punycodes() {
        assert_eq!(normalize_name("Example.COM.").unwrap(), "example.com");
        assert_eq!(normalize_name("münchen.de").unwrap(), "xn--mnchen-3ya.de");
        assert_eq!(
            normalize_name("_dmarc.Example.com").unwrap(),
            "_dmarc.example.com"
        );
        for bad in [
            "",
            " ",
            "a b.com",
            "-x.com",
            "x-.com",
            "a..com",
            "*.example.com",
        ] {
            assert!(
                matches!(normalize_name(bad), Err(DnsError::Invalid(_))),
                "{bad:?} must be invalid"
            );
        }
    }

    #[test]
    fn in_zone_requires_label_boundary() {
        assert!(in_zone("mail.example.com", "example.com"));
        assert!(in_zone("example.com", "example.com"));
        assert!(!in_zone("evilexample.com", "example.com"));
        assert!(!in_zone("example.com.evil.org", "example.com"));
    }

    #[test]
    fn plan_marks_identical_record_unchanged_and_missing_as_create() {
        let d = vec![
            desired(RecordType::A, "mail.example.com", "203.0.113.5"),
            desired(RecordType::A, "www.example.com", "203.0.113.5"),
        ];
        let e = vec![existing(
            "1",
            RecordType::A,
            "mail.example.com",
            "203.0.113.5",
        )];
        let items = plan("example.com", &d, &e).unwrap();
        assert_eq!(items[0].action, PlanAction::Unchanged);
        assert_eq!(items[1].action, PlanAction::Create);
        assert_eq!((items[0].index, items[1].index), (0, 1));
    }

    #[test]
    fn plan_conflicts_on_different_a_cname_mx_at_same_name() {
        let a = plan(
            "example.com",
            &[desired(RecordType::A, "mail.example.com", "203.0.113.5")],
            &[existing(
                "1",
                RecordType::A,
                "mail.example.com",
                "198.51.100.9",
            )],
        )
        .unwrap();
        assert!(matches!(&a[0].action, PlanAction::Conflict { existing } if existing.len() == 1));

        let mx = plan(
            "example.com",
            &[desired(RecordType::Mx, "example.com", "mail.example.com")],
            &[existing("2", RecordType::Mx, "example.com", "other.net")],
        )
        .unwrap();
        assert!(matches!(mx[0].action, PlanAction::Conflict { .. }));

        // A CNAME at the same name blocks an A record, and vice versa.
        let cname_blocks_a = plan(
            "example.com",
            &[desired(RecordType::A, "mail.example.com", "203.0.113.5")],
            &[existing(
                "3",
                RecordType::Cname,
                "mail.example.com",
                "x.net",
            )],
        )
        .unwrap();
        assert!(matches!(
            cname_blocks_a[0].action,
            PlanAction::Conflict { .. }
        ));
        let a_blocks_cname = plan(
            "example.com",
            &[desired(
                RecordType::Cname,
                "autoconfig.example.com",
                "mail.example.com",
            )],
            &[existing(
                "4",
                RecordType::A,
                "autoconfig.example.com",
                "203.0.113.5",
            )],
        )
        .unwrap();
        assert!(matches!(
            a_blocks_cname[0].action,
            PlanAction::Conflict { .. }
        ));
    }

    #[test]
    fn plan_spf_dkim_dmarc_txt_conflict_when_differing_but_other_txt_coexists() {
        let spf = desired(RecordType::Txt, "example.com", "v=spf1 mx -all");
        let verification = existing(
            "1",
            RecordType::Txt,
            "example.com",
            "google-site-verification=abc",
        );
        let items = plan("example.com", std::slice::from_ref(&spf), &[verification]).unwrap();
        assert_eq!(items[0].action, PlanAction::Create);

        let old_spf = existing(
            "2",
            RecordType::Txt,
            "example.com",
            "v=spf1 include:old.net ~all",
        );
        let items = plan("example.com", std::slice::from_ref(&spf), &[old_spf]).unwrap();
        assert!(matches!(items[0].action, PlanAction::Conflict { .. }));

        let dmarc = desired(RecordType::Txt, "_dmarc.example.com", "v=DMARC1; p=none");
        let old_dmarc = existing(
            "3",
            RecordType::Txt,
            "_dmarc.example.com",
            "v=DMARC1; p=reject",
        );
        let items = plan("example.com", &[dmarc], &[old_dmarc]).unwrap();
        assert!(matches!(items[0].action, PlanAction::Conflict { .. }));

        let dkim = desired(
            RecordType::Txt,
            "mail._domainkey.example.com",
            "v=DKIM1; k=rsa; p=NEW",
        );
        let old_dkim = existing(
            "4",
            RecordType::Txt,
            "mail._domainkey.example.com",
            "v=DKIM1; k=rsa; p=OLD",
        );
        let items = plan("example.com", &[dkim], &[old_dkim]).unwrap();
        assert!(matches!(items[0].action, PlanAction::Conflict { .. }));
    }

    #[test]
    fn plan_txt_comparison_ignores_quotes_and_chunk_boundaries() {
        let long = format!("v=DKIM1; k=rsa; p={}", "A".repeat(300));
        let chunked = format!("\"{}\" \"{}\"", &long[..255], &long[255..]);
        let items = plan(
            "example.com",
            &[desired(
                RecordType::Txt,
                "mail._domainkey.example.com",
                &long,
            )],
            &[existing(
                "1",
                RecordType::Txt,
                "mail._domainkey.example.com",
                &chunked,
            )],
        )
        .unwrap();
        assert_eq!(items[0].action, PlanAction::Unchanged);
    }

    #[test]
    fn plan_reports_two_existing_spf_records_as_one_conflict_listing_both() {
        let spf = desired(RecordType::Txt, "example.com", "v=spf1 mx -all");
        let e = vec![
            existing("1", RecordType::Txt, "example.com", "v=spf1 mx -all"),
            existing(
                "2",
                RecordType::Txt,
                "example.com",
                "v=spf1 include:a.net ~all",
            ),
        ];
        let items = plan("example.com", &[spf], &e).unwrap();
        assert_eq!(items.len(), 1);
        match &items[0].action {
            PlanAction::Conflict { existing } => {
                let mut ids: Vec<_> = existing.iter().map(|r| r.id.as_str()).collect();
                ids.sort_unstable();
                assert_eq!(ids, ["1", "2"]);
            }
            other => panic!("expected conflict, got {other:?}"),
        }
    }

    fn with_priority(mut record: DesiredRecord, priority: u16) -> DesiredRecord {
        record.priority = Some(priority);
        record
    }

    fn existing_with_priority(
        id: &str,
        rtype: RecordType,
        name: &str,
        content: &str,
        priority: u16,
    ) -> DnsRecord {
        let mut record = existing(id, rtype, name, content);
        record.priority = Some(priority);
        record
    }

    #[test]
    fn cname_target_compares_case_and_trailing_dot_insensitively() {
        let d = [desired(
            RecordType::Cname,
            "www.example.com",
            "Host.Example.NET",
        )];
        let e = [existing(
            "1",
            RecordType::Cname,
            "www.example.com",
            "host.example.net.",
        )];
        assert_eq!(
            plan("example.com", &d, &e).unwrap()[0].action,
            PlanAction::Unchanged
        );
    }

    #[test]
    fn mx_and_srv_differ_by_priority_or_target() {
        for rtype in [RecordType::Mx, RecordType::Srv] {
            let d = [with_priority(
                desired(rtype, "example.com", "mail.example.com"),
                10,
            )];
            let same = [existing_with_priority(
                "1",
                rtype,
                "example.com",
                "mail.example.com.",
                10,
            )];
            assert_eq!(
                plan("example.com", &d, &same).unwrap()[0].action,
                PlanAction::Unchanged,
                "{rtype:?} identical"
            );
            let other_priority = [existing_with_priority(
                "1",
                rtype,
                "example.com",
                "mail.example.com",
                20,
            )];
            assert!(
                matches!(
                    plan("example.com", &d, &other_priority).unwrap()[0].action,
                    PlanAction::Conflict { .. }
                ),
                "{rtype:?} priority differs"
            );
            let other_target = [existing_with_priority(
                "1",
                rtype,
                "example.com",
                "other.example.com",
                10,
            )];
            assert!(
                matches!(
                    plan("example.com", &d, &other_target).unwrap()[0].action,
                    PlanAction::Conflict { .. }
                ),
                "{rtype:?} target differs"
            );
        }
    }

    #[test]
    fn plan_rejects_name_outside_zone() {
        let r = plan(
            "example.com",
            &[desired(RecordType::A, "mail.other.org", "203.0.113.5")],
            &[],
        );
        assert!(matches!(r, Err(DnsError::Invalid(_))));
    }
}
