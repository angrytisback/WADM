//! Builders for the record sets WADM offers to create.

use super::{normalize_name, DesiredRecord, DnsError, RecordType, DEFAULT_TTL};
use async_trait::async_trait;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    Public,
    Private,
    Cgnat,
    Loopback,
    LinkLocal,
    Unspecified,
}

pub fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified() {
                IpClass::Unspecified
            } else if v4.is_loopback() {
                IpClass::Loopback
            } else if v4.is_link_local() {
                IpClass::LinkLocal
            } else if v4.is_private() {
                IpClass::Private
            } else if o[0] == 100 && (64..=127).contains(&o[1]) {
                IpClass::Cgnat
            } else {
                IpClass::Public
            }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            if v6.is_unspecified() {
                IpClass::Unspecified
            } else if v6.is_loopback() {
                IpClass::Loopback
            } else if first & 0xffc0 == 0xfe80 {
                IpClass::LinkLocal
            } else if first & 0xfe00 == 0xfc00 {
                IpClass::Private
            } else {
                IpClass::Public
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DetectedIps {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

/// Source address the OS would use to reach `target`. A connected UDP socket
/// sends no packet; it only makes the kernel pick a route.
fn local_address_towards(target: &str, bind: &str) -> Option<IpAddr> {
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(target).ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

/// Public addresses of this host taken from its own routing table; nothing is sent.
pub fn detect_public_ips() -> DetectedIps {
    let v4 = match local_address_towards("192.0.2.1:9", "0.0.0.0:0") {
        Some(IpAddr::V4(ip)) if classify_ip(IpAddr::V4(ip)) == IpClass::Public => Some(ip),
        _ => None,
    };
    let v6 = match local_address_towards("[2001:db8::1]:9", "[::]:0") {
        Some(IpAddr::V6(ip)) if classify_ip(IpAddr::V6(ip)) == IpClass::Public => Some(ip),
        _ => None,
    };
    DetectedIps { v4, v6 }
}

fn address_record(rtype: RecordType, host: &str, content: String) -> DesiredRecord {
    DesiredRecord {
        rtype,
        name: host.to_string(),
        content,
        ttl: DEFAULT_TTL,
        priority: None,
        proxied: false,
    }
}

/// Only public addresses are ever published; others are dropped.
fn public_only(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    (
        v4.filter(|ip| classify_ip(IpAddr::V4(*ip)) == IpClass::Public),
        v6.filter(|ip| classify_ip(IpAddr::V6(*ip)) == IpClass::Public),
    )
}

/// Fails with `Invalid("public_ip_required")` unless at least one address is public.
pub fn ensure_public_ip(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> Result<(), DnsError> {
    let (v4, v6) = public_only(v4, v6);
    if v4.is_none() && v6.is_none() {
        return Err(DnsError::Invalid("public_ip_required".into()));
    }
    Ok(())
}

/// A/AAAA records for the panel hostname. Fails with `Invalid("public_ip_required")`
/// when no public address is available.
pub fn panel_records(
    host: &str,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
) -> Result<Vec<DesiredRecord>, DnsError> {
    let host = normalize_name(host)?;
    let (v4, v6) = public_only(v4, v6);
    let mut records = Vec::new();
    if let Some(ip) = v4 {
        records.push(address_record(RecordType::A, &host, ip.to_string()));
    }
    if let Some(ip) = v6 {
        records.push(address_record(RecordType::Aaaa, &host, ip.to_string()));
    }
    if records.is_empty() {
        return Err(DnsError::Invalid("public_ip_required".into()));
    }
    Ok(records)
}

/// Public half of a DKIM key as published in DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimKey {
    pub selector: String,
    pub public_txt: String,
}

/// Parses the BIND-style `mail.txt` that docker-mailserver writes.
pub fn parse_dkim_txt(file_contents: &str) -> Result<DkimKey, DnsError> {
    let unsupported = || DnsError::Invalid("unsupported_dkim_layout".into());

    // `<selector>._domainkey IN TXT ( "chunk" "chunk" ) ; comment`
    let marker = file_contents.find("._domainkey").ok_or_else(unsupported)?;
    let line_start = file_contents[..marker].rfind('\n').map_or(0, |i| i + 1);
    let selector = &file_contents[line_start..marker];
    if selector.is_empty()
        || !selector
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(unsupported());
    }

    let rest = &file_contents[marker..];
    let open = rest.find('(').ok_or_else(unsupported)?;
    let close = rest[open..]
        .find(')')
        .map(|i| open + i)
        .ok_or_else(unsupported)?;
    let mut public_txt = String::new();
    let mut in_quote = false;
    for ch in rest[open + 1..close].chars() {
        match (ch, in_quote) {
            ('"', _) => in_quote = !in_quote,
            (c, true) => public_txt.push(c),
            _ => {}
        }
    }
    if in_quote {
        return Err(unsupported());
    }

    let compact: String = public_txt.chars().filter(|c| !c.is_whitespace()).collect();
    let p_value = compact.split(';').find_map(|part| part.strip_prefix("p="));
    if !compact.starts_with("v=DKIM1") || p_value.is_none_or(str::is_empty) {
        return Err(unsupported());
    }
    // Chunks already carry their own separators ("...rsa; " + "p=..."); only the
    // trailing blank of the whole value is noise.
    Ok(DkimKey {
        selector: selector.to_string(),
        public_txt: public_txt.trim().to_string(),
    })
}

fn mail_record(
    rtype: RecordType,
    name: String,
    content: String,
    priority: Option<u16>,
) -> DesiredRecord {
    DesiredRecord {
        rtype,
        name,
        content,
        ttl: DEFAULT_TTL,
        priority,
        proxied: false,
    }
}

/// Every record the mail wizard proposes for `domain` (mail host is `mail.<domain>`).
pub fn mail_records(
    domain: &str,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    dkim: &DkimKey,
) -> Result<Vec<DesiredRecord>, DnsError> {
    let domain = normalize_name(domain)?;
    let host = format!("mail.{domain}");
    let (v4, v6) = public_only(v4, v6);
    if v4.is_none() && v6.is_none() {
        return Err(DnsError::Invalid("public_ip_required".into()));
    }

    let mut records = Vec::new();
    if let Some(ip) = v4 {
        records.push(address_record(RecordType::A, &host, ip.to_string()));
    }
    if let Some(ip) = v6 {
        records.push(address_record(RecordType::Aaaa, &host, ip.to_string()));
    }
    records.push(mail_record(
        RecordType::Mx,
        domain.clone(),
        host.clone(),
        Some(10),
    ));
    records.push(mail_record(
        RecordType::Txt,
        domain.clone(),
        "v=spf1 mx -all".into(),
        None,
    ));
    records.push(mail_record(
        RecordType::Txt,
        format!("{}._domainkey.{domain}", dkim.selector),
        dkim.public_txt.clone(),
        None,
    ));
    records.push(mail_record(
        RecordType::Txt,
        format!("_dmarc.{domain}"),
        format!("v=DMARC1; p=none; rua=mailto:postmaster@{domain}"),
        None,
    ));
    for alias in ["autoconfig", "autodiscover"] {
        records.push(mail_record(
            RecordType::Cname,
            format!("{alias}.{domain}"),
            host.clone(),
            None,
        ));
    }
    for (service, port) in [("_submission", 587), ("_imaps", 993)] {
        records.push(mail_record(
            RecordType::Srv,
            format!("{service}._tcp.{domain}"),
            format!("1 {port} {host}"),
            Some(0),
        ));
    }
    Ok(records)
}

/// Builds desired DNS records for an App Store template deployed on `domain`.
///
/// Web apps (`internal_web_port.is_some()`) automatically receive `A`/`AAAA` records
/// for `domain` unless the manifest already declares an `A`/`AAAA` record for
/// `{{DOMAIN}}`. Any `dns_records` entries in the manifest are interpolated with
/// `{{DOMAIN}}`, `{{HOST}}`, `{{PUBLIC_IP}}`, and `{{PUBLIC_IP6}}`.
pub fn app_records(
    domain: &str,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    template: &crate::apps::manifest::AppTemplate,
) -> Result<Vec<DesiredRecord>, DnsError> {
    let domain = normalize_name(domain)?;
    let (v4, v6) = public_only(v4, v6);
    if v4.is_none() && v6.is_none() {
        return Err(DnsError::Invalid("public_ip_required".into()));
    }

    let mut records = Vec::new();
    let has_root_a = template.dns_records.iter().any(|r| {
        r.rtype.eq_ignore_ascii_case("A") && (r.name == "{{DOMAIN}}" || r.name == "{{HOST}}")
    });
    let has_root_aaaa = template.dns_records.iter().any(|r| {
        r.rtype.eq_ignore_ascii_case("AAAA") && (r.name == "{{DOMAIN}}" || r.name == "{{HOST}}")
    });

    if template.ports.internal_web_port.is_some() {
        if let Some(ip) = v4 {
            if !has_root_a {
                records.push(address_record(RecordType::A, &domain, ip.to_string()));
            }
        }
        if let Some(ip) = v6 {
            if !has_root_aaaa {
                records.push(address_record(RecordType::Aaaa, &domain, ip.to_string()));
            }
        }
    }

    let ip4_str = v4.map(|ip| ip.to_string());
    let ip6_str = v6.map(|ip| ip.to_string());

    for req in &template.dns_records {
        let rtype = match req.rtype.to_ascii_uppercase().as_str() {
            "A" => RecordType::A,
            "AAAA" => RecordType::Aaaa,
            "CNAME" => RecordType::Cname,
            "MX" => RecordType::Mx,
            "TXT" => RecordType::Txt,
            "SRV" => RecordType::Srv,
            other => {
                return Err(DnsError::Invalid(format!(
                    "unsupported DNS record type '{other}' in app manifest '{}'",
                    template.id
                )))
            }
        };

        if req.content.contains("{{PUBLIC_IP}}") && ip4_str.is_none() {
            continue;
        }
        if req.content.contains("{{PUBLIC_IP6}}") && ip6_str.is_none() {
            continue;
        }

        let name = normalize_name(
            &req.name
                .replace("{{DOMAIN}}", &domain)
                .replace("{{HOST}}", &domain),
        )?;
        let mut content = req
            .content
            .replace("{{DOMAIN}}", &domain)
            .replace("{{HOST}}", &domain);
        if let Some(ref ip) = ip4_str {
            content = content.replace("{{PUBLIC_IP}}", ip);
        }
        if let Some(ref ip6) = ip6_str {
            content = content.replace("{{PUBLIC_IP6}}", ip6);
        }

        records.push(DesiredRecord {
            rtype,
            name,
            content,
            ttl: 300,
            priority: req.priority,
            proxied: false,
        });
    }

    if records.is_empty() {
        return Err(DnsError::Invalid(format!(
            "app '{}' has no DNS records to configure",
            template.id
        )));
    }
    Ok(records)
}

/// Runs `docker` commands; abstracted so the DKIM flow can be tested without Docker.
#[async_trait]
pub trait ContainerRuntime: Send + Sync {
    /// `docker <args>`: `Ok(stdout)` on exit status 0, `Err(reason)` otherwise.
    async fn docker(&self, args: &[&str]) -> Result<String, String>;
}

/// The real thing: the `docker` CLI, run like the other privileged commands.
pub struct DockerCli;

#[async_trait]
impl ContainerRuntime for DockerCli {
    async fn docker(&self, args: &[&str]) -> Result<String, String> {
        // Same privilege handling as the rest of the panel's docker calls.
        let output = tokio::process::Command::from(crate::api::docker::docker_command(args))
            .output()
            .await
            .map_err(|e| format!("cannot run docker: {e}"))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailContainer {
    pub running: bool,
    /// Whether `/tmp/docker-mailserver` is mounted (needed to keep DKIM keys).
    pub has_config_volume: bool,
}

const CONFIG_DIR: &str = "/tmp/docker-mailserver";

/// A container that does not exist is simply "not running".
pub async fn inspect_mail_container(rt: &dyn ContainerRuntime, container: &str) -> MailContainer {
    let format = "{{.State.Running}}|{{range .Mounts}}{{.Destination}};{{end}}";
    let Ok(out) = rt.docker(&["inspect", "-f", format, container]).await else {
        return MailContainer {
            running: false,
            has_config_volume: false,
        };
    };
    let (state, mounts) = out.trim().split_once('|').unwrap_or((out.trim(), ""));
    MailContainer {
        running: state == "true",
        has_config_volume: mounts.split(';').any(|m| m == CONFIG_DIR),
    }
}

/// Locations of the public key file, by signer (OpenDKIM, then Rspamd).
fn dkim_paths(domain: &str) -> [String; 2] {
    [
        format!("{CONFIG_DIR}/opendkim/keys/{domain}/mail.txt"),
        format!("{CONFIG_DIR}/rspamd/dkim/rsa-2048-mail-{domain}.public.txt"),
    ]
}

async fn read_existing_dkim(
    rt: &dyn ContainerRuntime,
    container: &str,
    domain: &str,
) -> Result<Option<DkimKey>, DnsError> {
    for path in dkim_paths(domain) {
        if let Ok(contents) = rt.docker(&["exec", container, "cat", &path]).await {
            return parse_dkim_txt(&contents).map(Some);
        }
    }
    Ok(None)
}

/// Returns the DKIM key for `domain`, generating it (and restarting the container so
/// the signer loads it) when the container has none yet.
pub async fn read_or_create_dkim(
    rt: &dyn ContainerRuntime,
    container: &str,
    domain: &str,
) -> Result<DkimKey, DnsError> {
    // The name becomes part of a path inside the container: validate it first.
    let domain = normalize_name(domain)?;
    if let Some(key) = read_existing_dkim(rt, container, &domain).await? {
        return Ok(key);
    }
    rt.docker(&[
        "exec", container, "setup", "config", "dkim", "domain", &domain,
    ])
    .await
    .map_err(|e| DnsError::Upstream(format!("could not generate the DKIM key: {e}")))?;
    rt.docker(&["restart", container])
        .await
        .map_err(|e| DnsError::Upstream(format!("could not restart the mail server: {e}")))?;
    read_existing_dkim(rt, container, &domain)
        .await?
        .ok_or_else(|| DnsError::Invalid("unsupported_dkim_layout".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::RecordType;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classify_ip_covers_rfc1918_cgnat_loopback_linklocal_and_ula() {
        assert_eq!(classify_ip(ip("10.0.0.1")), IpClass::Private);
        assert_eq!(classify_ip(ip("172.16.0.1")), IpClass::Private);
        assert_eq!(classify_ip(ip("172.31.255.255")), IpClass::Private);
        assert_eq!(classify_ip(ip("192.168.1.1")), IpClass::Private);
        assert_eq!(classify_ip(ip("fd00::1")), IpClass::Private);
        assert_eq!(classify_ip(ip("100.64.0.1")), IpClass::Cgnat);
        assert_eq!(classify_ip(ip("100.127.255.255")), IpClass::Cgnat);
        assert_eq!(classify_ip(ip("127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify_ip(ip("::1")), IpClass::Loopback);
        assert_eq!(classify_ip(ip("169.254.1.1")), IpClass::LinkLocal);
        assert_eq!(classify_ip(ip("fe80::1")), IpClass::LinkLocal);
        assert_eq!(classify_ip(ip("0.0.0.0")), IpClass::Unspecified);
        assert_eq!(classify_ip(ip("8.8.8.8")), IpClass::Public);
        assert_eq!(
            classify_ip(ip("172.32.0.1")),
            IpClass::Public,
            "just outside 172.16/12"
        );
        assert_eq!(
            classify_ip(ip("100.128.0.1")),
            IpClass::Public,
            "just outside 100.64/10"
        );
        assert_eq!(classify_ip(ip("2606:4700::1111")), IpClass::Public);
    }

    #[test]
    fn panel_records_builds_a_and_aaaa_with_ttl_300_and_proxied_false() {
        let recs = panel_records(
            "Panel.Example.com.",
            Some("203.0.113.5".parse().unwrap()),
            Some("2001:db8::5".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(
            (
                recs[0].rtype,
                recs[0].name.as_str(),
                recs[0].content.as_str()
            ),
            (RecordType::A, "panel.example.com", "203.0.113.5")
        );
        assert_eq!(
            (recs[1].rtype, recs[1].content.as_str()),
            (RecordType::Aaaa, "2001:db8::5")
        );
        assert!(recs.iter().all(|r| r.ttl == 300 && !r.proxied));
    }

    #[test]
    fn panel_records_without_any_public_ip_requires_one() {
        assert_eq!(
            panel_records("panel.example.com", None, None),
            Err(DnsError::Invalid("public_ip_required".into()))
        );
    }

    #[test]
    fn panel_records_never_publish_a_private_address() {
        let r = panel_records(
            "panel.example.com",
            Some("192.168.1.10".parse().unwrap()),
            None,
        );
        assert_eq!(r, Err(DnsError::Invalid("public_ip_required".into())));
        let only_v4 = panel_records(
            "panel.example.com",
            Some("203.0.113.5".parse().unwrap()),
            Some("fe80::1".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(only_v4.len(), 1, "a link-local AAAA must be dropped");
    }

    #[test]
    fn panel_records_normalizes_host_and_rejects_invalid_ones() {
        let recs = panel_records(
            "münchen.example.com",
            Some("203.0.113.5".parse().unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(recs[0].name, "xn--mnchen-3ya.example.com");
        assert!(matches!(
            panel_records("not a host", Some("203.0.113.5".parse().unwrap()), None),
            Err(DnsError::Invalid(_))
        ));
    }

    #[test]
    fn detect_public_ips_only_ever_returns_public_addresses() {
        let d = detect_public_ips();
        if let Some(v4) = d.v4 {
            assert_eq!(classify_ip(IpAddr::V4(v4)), IpClass::Public);
        }
        if let Some(v6) = d.v6 {
            assert_eq!(classify_ip(IpAddr::V6(v6)), IpClass::Public);
        }
    }
    const DMS_MAIL_TXT: &str = "mail._domainkey\tIN\tTXT\t( \"v=DKIM1; h=sha256; k=rsa; \"\n\t  \"p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAabc\"\n\t  \"defGHIJKLMNOPQRSTUVWXYZ0123456789\" )  ; ----- DKIM key mail for example.com\n";

    #[test]
    fn parse_dkim_txt_joins_chunks_and_extracts_selector() {
        let key = parse_dkim_txt(DMS_MAIL_TXT).unwrap();
        assert_eq!(key.selector, "mail");
        assert_eq!(
            key.public_txt,
            "v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAabcdefGHIJKLMNOPQRSTUVWXYZ0123456789"
        );
    }

    #[test]
    fn parse_dkim_txt_rejects_unknown_layout() {
        for bad in [
            "",
            "not a dns file",
            "mail._domainkey IN TXT ( \"v=spf1 -all\" )",
            "mail._domainkey IN TXT ( \"v=DKIM1; k=rsa; p=\" )",
            "( \"v=DKIM1; k=rsa; p=AAAA\" )",
            "ev il._domainkey IN TXT ( \"v=DKIM1; k=rsa; p=AAAA\" )",
        ] {
            assert_eq!(
                parse_dkim_txt(bad),
                Err(DnsError::Invalid("unsupported_dkim_layout".into())),
                "{bad:?}"
            );
        }
    }

    fn sample_dkim() -> DkimKey {
        DkimKey {
            selector: "mail".into(),
            public_txt: "v=DKIM1; k=rsa; p=AAAA".into(),
        }
    }

    #[test]
    fn mail_records_has_expected_set_for_example_com() {
        let recs = mail_records(
            "Example.COM.",
            Some("203.0.113.5".parse().unwrap()),
            Some("2001:db8::5".parse().unwrap()),
            &sample_dkim(),
        )
        .unwrap();
        let got: Vec<(RecordType, &str, &str, Option<u16>)> = recs
            .iter()
            .map(|r| (r.rtype, r.name.as_str(), r.content.as_str(), r.priority))
            .collect();
        assert_eq!(
            got,
            vec![
                (RecordType::A, "mail.example.com", "203.0.113.5", None),
                (RecordType::Aaaa, "mail.example.com", "2001:db8::5", None),
                (RecordType::Mx, "example.com", "mail.example.com", Some(10)),
                (RecordType::Txt, "example.com", "v=spf1 mx -all", None),
                (
                    RecordType::Txt,
                    "mail._domainkey.example.com",
                    "v=DKIM1; k=rsa; p=AAAA",
                    None
                ),
                (
                    RecordType::Txt,
                    "_dmarc.example.com",
                    "v=DMARC1; p=none; rua=mailto:postmaster@example.com",
                    None
                ),
                (
                    RecordType::Cname,
                    "autoconfig.example.com",
                    "mail.example.com",
                    None
                ),
                (
                    RecordType::Cname,
                    "autodiscover.example.com",
                    "mail.example.com",
                    None
                ),
                (
                    RecordType::Srv,
                    "_submission._tcp.example.com",
                    "1 587 mail.example.com",
                    Some(0)
                ),
                (
                    RecordType::Srv,
                    "_imaps._tcp.example.com",
                    "1 993 mail.example.com",
                    Some(0)
                ),
            ]
        );
        assert!(recs.iter().all(|r| r.ttl == 300 && !r.proxied));
    }

    #[test]
    fn mail_records_needs_a_public_ip_and_never_publishes_a_private_one() {
        let private = mail_records(
            "example.com",
            Some("10.0.0.2".parse().unwrap()),
            None,
            &sample_dkim(),
        );
        assert_eq!(private, Err(DnsError::Invalid("public_ip_required".into())));
        let v4_only = mail_records(
            "example.com",
            Some("203.0.113.5".parse().unwrap()),
            Some("fe80::1".parse().unwrap()),
            &sample_dkim(),
        )
        .unwrap();
        assert!(v4_only.iter().all(|r| r.rtype != RecordType::Aaaa));
    }

    #[test]
    fn mail_records_rejects_an_invalid_domain() {
        assert!(mail_records(
            "bad domain!",
            Some("203.0.113.5".parse().unwrap()),
            None,
            &sample_dkim()
        )
        .is_err());
    }
    /// Scripted stand-in for the docker CLI.
    struct FakeDocker {
        files: std::sync::Mutex<std::collections::HashMap<String, String>>,
        /// What `setup config dkim` writes (path, contents); `None` = writes nothing.
        generates: Option<(String, String)>,
        inspect: Result<String, String>,
        calls: std::sync::Mutex<Vec<Vec<String>>>,
    }

    impl FakeDocker {
        fn new() -> Self {
            Self {
                files: Default::default(),
                generates: None,
                inspect: Ok("true|/var/mail;/tmp/docker-mailserver;".into()),
                calls: Default::default(),
            }
        }
        fn with_file(self, path: &str, contents: &str) -> Self {
            self.files
                .lock()
                .unwrap()
                .insert(path.into(), contents.into());
            self
        }
        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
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
                ["exec", _, "setup", "config", "dkim", "domain", _] => {
                    if let Some((path, body)) = &self.generates {
                        self.files
                            .lock()
                            .unwrap()
                            .insert(path.clone(), body.clone());
                    }
                    Ok(String::new())
                }
                ["restart", _] => Ok(String::new()),
                other => Err(format!("unexpected docker call: {other:?}")),
            }
        }
    }

    const OPENDKIM_PATH: &str = "/tmp/docker-mailserver/opendkim/keys/example.com/mail.txt";
    const RSPAMD_PATH: &str =
        "/tmp/docker-mailserver/rspamd/dkim/rsa-2048-mail-example.com.public.txt";

    fn restarts(rt: &FakeDocker) -> usize {
        rt.calls().iter().filter(|c| c[0] == "restart").count()
    }
    fn generations(rt: &FakeDocker) -> usize {
        rt.calls()
            .iter()
            .filter(|c| c.contains(&"setup".to_string()))
            .count()
    }

    #[tokio::test]
    async fn an_existing_opendkim_key_is_read_without_generating_or_restarting() {
        let rt = FakeDocker::new().with_file(OPENDKIM_PATH, DMS_MAIL_TXT);
        let key = read_or_create_dkim(&rt, "mailserver", "example.com")
            .await
            .unwrap();
        assert_eq!(key.selector, "mail");
        assert_eq!((generations(&rt), restarts(&rt)), (0, 0));
    }

    #[tokio::test]
    async fn an_existing_rspamd_key_is_read_too() {
        let rt = FakeDocker::new().with_file(RSPAMD_PATH, DMS_MAIL_TXT);
        assert!(read_or_create_dkim(&rt, "mailserver", "example.com")
            .await
            .is_ok());
        assert_eq!((generations(&rt), restarts(&rt)), (0, 0));
    }

    #[tokio::test]
    async fn a_missing_key_is_generated_then_the_container_restarted_then_read() {
        let mut rt = FakeDocker::new();
        rt.generates = Some((OPENDKIM_PATH.into(), DMS_MAIL_TXT.into()));
        let key = read_or_create_dkim(&rt, "mailserver", "example.com")
            .await
            .unwrap();
        assert_eq!(key.selector, "mail");
        assert_eq!((generations(&rt), restarts(&rt)), (1, 1));
        let calls = rt.calls();
        let gen = calls
            .iter()
            .position(|c| c.contains(&"setup".to_string()))
            .unwrap();
        let restart = calls.iter().position(|c| c[0] == "restart").unwrap();
        assert!(gen < restart, "generate before restart");
        assert!(
            calls
                .iter()
                .any(|c| c.last().map(String::as_str) == Some("example.com")),
            "the domain is its own argument, never part of a shell string: {calls:?}"
        );
    }

    #[tokio::test]
    async fn generation_that_produces_no_known_file_fails_clearly() {
        let rt = FakeDocker::new();
        assert_eq!(
            read_or_create_dkim(&rt, "mailserver", "example.com").await,
            Err(DnsError::Invalid("unsupported_dkim_layout".into()))
        );
    }

    #[tokio::test]
    async fn an_unreadable_existing_file_is_never_regenerated_over() {
        let rt = FakeDocker::new().with_file(OPENDKIM_PATH, "garbage");
        assert_eq!(
            read_or_create_dkim(&rt, "mailserver", "example.com").await,
            Err(DnsError::Invalid("unsupported_dkim_layout".into()))
        );
        assert_eq!((generations(&rt), restarts(&rt)), (0, 0));
    }

    #[tokio::test]
    async fn a_domain_that_could_escape_a_path_is_rejected_before_any_docker_call() {
        let rt = FakeDocker::new();
        for bad in ["../../etc", "a b", "x;rm -rf /", "", "exa/mple.com"] {
            assert!(
                read_or_create_dkim(&rt, "mailserver", bad).await.is_err(),
                "{bad:?}"
            );
        }
        assert!(rt.calls().is_empty());
    }

    #[tokio::test]
    async fn inspect_reports_running_state_and_the_config_volume() {
        let rt = FakeDocker::new();
        assert_eq!(
            inspect_mail_container(&rt, "mailserver").await,
            MailContainer {
                running: true,
                has_config_volume: true
            }
        );
        let mut old = FakeDocker::new();
        old.inspect = Ok("true|/var/mail;/var/mail-state;".into());
        assert_eq!(
            inspect_mail_container(&old, "mailserver").await,
            MailContainer {
                running: true,
                has_config_volume: false
            }
        );
        let mut stopped = FakeDocker::new();
        stopped.inspect = Ok("false|/var/mail;/tmp/docker-mailserver;".into());
        assert!(!inspect_mail_container(&stopped, "mailserver").await.running);
        let mut missing = FakeDocker::new();
        missing.inspect = Err("No such object".into());
        assert_eq!(
            inspect_mail_container(&missing, "mailserver").await,
            MailContainer {
                running: false,
                has_config_volume: false
            }
        );
    }

    #[test]
    fn app_records_generates_a_and_aaaa_for_web_apps_without_custom_dns() {
        let nextcloud = crate::apps::manifest::get_app_templates()
            .into_iter()
            .find(|t| t.id == "nextcloud")
            .expect("nextcloud template");
        let recs = app_records(
            "cloud.example.com",
            Some("203.0.113.5".parse().unwrap()),
            Some("2001:db8::5".parse().unwrap()),
            &nextcloud,
        )
        .unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(
            (
                recs[0].rtype,
                recs[0].name.as_str(),
                recs[0].content.as_str()
            ),
            (RecordType::A, "cloud.example.com", "203.0.113.5")
        );
        assert_eq!(
            (
                recs[1].rtype,
                recs[1].name.as_str(),
                recs[1].content.as_str()
            ),
            (RecordType::Aaaa, "cloud.example.com", "2001:db8::5")
        );
    }

    #[test]
    fn app_records_interpolates_manifest_dns_requirements() {
        let mut tpl = crate::apps::manifest::get_app_templates()
            .into_iter()
            .find(|t| t.id == "nextcloud")
            .unwrap();
        tpl.dns_records
            .push(crate::apps::manifest::DnsRecordRequirement {
                rtype: "TXT".to_string(),
                name: "_verify.{{DOMAIN}}".to_string(),
                content: "ip={{PUBLIC_IP}}".to_string(),
                priority: None,
                reason: None,
            });
        let recs = app_records(
            "cloud.example.com",
            Some("203.0.113.5".parse().unwrap()),
            None,
            &tpl,
        )
        .unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].rtype, RecordType::A);
        assert_eq!(
            (
                recs[1].rtype,
                recs[1].name.as_str(),
                recs[1].content.as_str()
            ),
            (
                RecordType::Txt,
                "_verify.cloud.example.com",
                "ip=203.0.113.5"
            )
        );
    }

    #[test]
    fn app_records_rejects_non_web_app_without_dns_records() {
        let wg = crate::apps::manifest::get_app_templates()
            .into_iter()
            .find(|t| t.id == "wireguard")
            .expect("wireguard template");
        let err = app_records(
            "vpn.example.com",
            Some("203.0.113.5".parse().unwrap()),
            None,
            &wg,
        )
        .unwrap_err();
        assert!(matches!(err, DnsError::Invalid(_)));
    }
}
