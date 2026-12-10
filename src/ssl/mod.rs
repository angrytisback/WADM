pub mod acme;
pub mod db;
pub mod dns01;
pub mod generator;
pub mod renewal;
pub mod tls;

#[allow(unused_imports)]
pub use db::{CertMetaUpdate, SslConfig, SslDatabase};

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

/// How Let's Encrypt validates domain ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcmeChallengeKind {
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "dns-01")]
    Dns01,
}

impl AcmeChallengeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "http-01" => Some(Self::Http01),
            "dns-01" => Some(Self::Dns01),
            _ => None,
        }
    }

    /// Reads a stored value; anything unknown behaves like the original HTTP-01 flow.
    pub fn from_stored(value: &str) -> Self {
        Self::parse(value).unwrap_or(Self::Http01)
    }
}

pub type AcmeChallengeStore = Arc<RwLock<HashMap<String, String>>>;

pub fn create_challenge_store() -> AcmeChallengeStore {
    Arc::new(RwLock::new(HashMap::new()))
}

pub fn get_certs_dir() -> PathBuf {
    let dir = if let Ok(custom_dir) = std::env::var("WADM_DATA_DIR") {
        PathBuf::from(custom_dir).join("certs")
    } else {
        let system_dir = PathBuf::from("/var/lib/wadm/certs");
        if system_dir.exists() || std::fs::create_dir_all(&system_dir).is_ok() {
            system_dir
        } else {
            let local_dir = PathBuf::from("./data/certs");
            let _ = std::fs::create_dir_all(&local_dir);
            local_dir
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }

    dir
}

pub fn get_cert_paths() -> (PathBuf, PathBuf) {
    let certs_dir = get_certs_dir();
    (
        certs_dir.join("fullchain.pem"),
        certs_dir.join("privkey.pem"),
    )
}

/// True for an IP literal or an RFC 1123 hostname (labels of letters, digits and inner
/// hyphens, each 1-63 chars, 253 total). `allow_wildcard` permits a leading `*.` label.
pub fn is_valid_hostname_or_ip(value: &str, allow_wildcard: bool) -> bool {
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let host = match value.strip_prefix("*.") {
        Some(rest) if allow_wildcard => rest,
        _ => value,
    };
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.trim_end_matches('.').split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[cfg(test)]
mod hostname_tests {
    use super::is_valid_hostname_or_ip;

    #[test]
    fn accepts_hostnames_and_ips() {
        for ok in [
            "localhost",
            "panel.example.com",
            "a-b.example.org",
            "10.0.0.5",
            "::1",
            "example.com.",
        ] {
            assert!(is_valid_hostname_or_ip(ok, false), "{ok}");
        }
        assert!(is_valid_hostname_or_ip("*.example.com", true));
    }

    #[test]
    fn rejects_malformed_values() {
        for bad in [
            "",
            " ",
            "-bad.com",
            "bad-.com",
            "a..b",
            "exa mple.com",
            "a/b",
            "a;rm -rf",
            "evil.com\nx",
            "ünicode.com",
            "*.example.com",
            &"a".repeat(64),
        ] {
            assert!(!is_valid_hostname_or_ip(bad, false), "{bad}");
        }
    }
}
