//! Builders for the record sets WADM offers to create.

use super::{normalize_name, DesiredRecord, DnsError, RecordType, DEFAULT_TTL};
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
}
