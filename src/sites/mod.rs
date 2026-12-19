//! First-class sites (vhosts) with independent per-site PHP and Nginx runtimes.
//!
//! The panel API, the database schema and the UI talk to [`SiteRuntimeDriver`] only, so the
//! container-based backend ([`container_driver::ContainerSiteDriver`]) can later be joined by a
//! host-native one without touching them.

pub mod catalog;
pub mod config;
pub mod container_driver;
pub mod db;
pub mod host_driver;
pub mod registry;
pub mod templates;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fmt;

pub use config::{LogKind, SiteConfig};
pub use db::SitesDatabase;

/// Resource limits and defaults; bounds keep a single site from claiming the whole host.
pub const MIN_MEMORY_MB: u32 = 64;
pub const MAX_MEMORY_MB: u32 = 8192;
pub const DEFAULT_MEMORY_MB: u32 = 256;
pub const MIN_CPUS: f32 = 0.1;
pub const MAX_CPUS: f32 = 8.0;
pub const DEFAULT_CPUS: f32 = 0.5;
pub const MAX_ALIASES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    /// Nginx only, serving static files / SPAs.
    Static,
    /// Nginx plus PHP-FPM.
    PhpNginx,
}

impl RuntimeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::PhpNginx => "php_nginx",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "static" => Some(Self::Static),
            "php_nginx" => Some(Self::PhpNginx),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteStatus {
    Creating,
    Running,
    Stopped,
    Updating,
    Error,
}

impl SiteStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Updating => "updating",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "creating" => Some(Self::Creating),
            "running" => Some(Self::Running),
            "stopped" => Some(Self::Stopped),
            "updating" => Some(Self::Updating),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Site {
    pub id: String,
    pub domain: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub runtime_kind: RuntimeKind,
    pub nginx_version: String,
    pub php_version: Option<String>,
    pub local_port: u16,
    pub memory_limit_mb: u32,
    pub cpus: f32,
    pub ssl_enabled: bool,
    pub status: SiteStatus,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteCreateRequest {
    pub domain: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub runtime_kind: RuntimeKind,
    #[serde(default)]
    pub nginx_version: Option<String>,
    #[serde(default)]
    pub php_version: Option<String>,
    #[serde(default)]
    pub memory_limit_mb: Option<u32>,
    #[serde(default)]
    pub cpus: Option<f32>,
}

/// A create request after validation: everything is normalized and allowlisted.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedSiteCreate {
    pub domain: String,
    pub aliases: Vec<String>,
    pub runtime_kind: RuntimeKind,
    pub nginx_version: String,
    pub php_version: Option<String>,
    pub memory_limit_mb: u32,
    pub cpus: f32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteRuntimeUpdate {
    #[serde(default)]
    pub nginx_version: Option<String>,
    #[serde(default)]
    pub php_version: Option<String>,
    #[serde(default)]
    pub memory_limit_mb: Option<u32>,
    #[serde(default)]
    pub cpus: Option<f32>,
    #[serde(default)]
    pub aliases: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteError {
    InvalidDomain(String),
    InvalidRuntime(String),
    InvalidResources(String),
    /// Rejected PHP settings or Nginx rules; `line` points into the custom Nginx snippet.
    InvalidConfig {
        message: String,
        line: Option<u32>,
    },
    DuplicateDomain(String),
    NotFound,
    DockerUnavailable,
    Driver(String),
    Storage(String),
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain(m) => write!(f, "Invalid domain: {m}"),
            Self::InvalidRuntime(m) => write!(f, "Invalid runtime: {m}"),
            Self::InvalidResources(m) => write!(f, "Invalid resource limits: {m}"),
            Self::InvalidConfig {
                message,
                line: Some(line),
            } => write!(
                f,
                "Invalid configuration (custom rules, line {line}): {message}"
            ),
            Self::InvalidConfig {
                message,
                line: None,
            } => write!(f, "Invalid configuration: {message}"),
            Self::DuplicateDomain(d) => write!(f, "A site or route for '{d}' already exists"),
            Self::NotFound => write!(f, "Site not found"),
            Self::DockerUnavailable => write!(f, "Docker is not available on this host"),
            Self::Driver(m) => write!(f, "Runtime driver error: {m}"),
            Self::Storage(m) => write!(f, "Storage error: {m}"),
        }
    }
}

impl std::error::Error for SiteError {}

impl From<rusqlite::Error> for SiteError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

/// Site ids are 12 lowercase hex chars; they name directories and containers, so anything
/// else is rejected before it can reach a path or a command line.
pub fn is_valid_site_id(id: &str) -> bool {
    id.len() == 12
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn new_site_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}

/// Lowercases, strips one trailing dot, IDNA-converts to punycode and validates DNS labels.
/// Wildcards, IP literals, single-label names, whitespace and anything that is not a plain
/// hostname are rejected, so the result is safe in file names, configs and `Host` matching.
pub fn normalize_domain(input: &str) -> Result<String, SiteError> {
    let bad = |m: &str| Err(SiteError::InvalidDomain(m.to_string()));
    if input.is_empty() || input.len() > 253 * 4 {
        return bad("domain must be 1-253 characters");
    }
    if input.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return bad("domain must not contain whitespace or control characters");
    }
    let trimmed = input.strip_suffix('.').unwrap_or(input);
    if trimmed.is_empty() || trimmed.ends_with('.') {
        return bad("domain is empty or ends with multiple dots");
    }
    let ascii = idna::domain_to_ascii(trimmed)
        .map_err(|_| SiteError::InvalidDomain("not a valid internationalized domain name".into()))?
        .to_ascii_lowercase();
    if ascii.is_empty() || ascii.len() > 253 {
        return bad("domain must be 1-253 characters");
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return bad("domain needs at least two labels (e.g. example.com)");
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return bad("each label must be 1-63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return bad("labels must not start or end with '-'");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return bad("labels may only contain letters, digits and '-'");
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return bad("the top-level label must not be numeric (IP addresses are not allowed)");
    }
    Ok(ascii)
}

fn normalize_aliases(primary: &str, raw: &[String]) -> Result<Vec<String>, SiteError> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in raw {
        let norm = normalize_domain(item)?;
        if norm == primary {
            return Err(SiteError::InvalidDomain(format!(
                "alias '{norm}' must differ from the primary domain"
            )));
        }
        if seen.insert(norm.clone()) {
            if out.len() >= MAX_ALIASES {
                return Err(SiteError::InvalidDomain(format!(
                    "a site may have at most {MAX_ALIASES} aliases"
                )));
            }
            out.push(norm);
        }
    }
    Ok(out)
}

fn validate_resources(memory: u32, cpus: f32) -> Result<(), SiteError> {
    if !(MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&memory) {
        return Err(SiteError::InvalidResources(format!(
            "memory_limit_mb must be between {MIN_MEMORY_MB} and {MAX_MEMORY_MB}"
        )));
    }
    if !cpus.is_finite() || !(MIN_CPUS..=MAX_CPUS).contains(&cpus) {
        return Err(SiteError::InvalidResources(format!(
            "cpus must be between {MIN_CPUS} and {MAX_CPUS}"
        )));
    }
    Ok(())
}

fn validated_versions(
    kind: RuntimeKind,
    nginx: Option<&str>,
    php: Option<&str>,
) -> Result<(String, Option<String>), SiteError> {
    let nginx = nginx.unwrap_or(catalog::DEFAULT_NGINX_VERSION);
    if !catalog::is_allowed_nginx_version(nginx) {
        return Err(SiteError::InvalidRuntime(format!(
            "unsupported Nginx version '{nginx}'"
        )));
    }
    let php = match kind {
        RuntimeKind::Static => {
            if php.is_some() {
                return Err(SiteError::InvalidRuntime(
                    "static sites cannot select a PHP version".into(),
                ));
            }
            None
        }
        RuntimeKind::PhpNginx => {
            let v = php.unwrap_or(catalog::DEFAULT_PHP_VERSION);
            if !catalog::is_allowed_php_version(v) {
                return Err(SiteError::InvalidRuntime(format!(
                    "unsupported PHP version '{v}'"
                )));
            }
            Some(v.to_string())
        }
    };
    Ok((nginx.to_string(), php))
}

impl SiteCreateRequest {
    pub fn validate(&self) -> Result<ValidatedSiteCreate, SiteError> {
        let domain = normalize_domain(&self.domain)?;
        let aliases = normalize_aliases(&domain, &self.aliases)?;
        let (nginx_version, php_version) = validated_versions(
            self.runtime_kind,
            self.nginx_version.as_deref(),
            self.php_version.as_deref(),
        )?;
        let memory_limit_mb = self.memory_limit_mb.unwrap_or(DEFAULT_MEMORY_MB);
        let cpus = self.cpus.unwrap_or(DEFAULT_CPUS);
        validate_resources(memory_limit_mb, cpus)?;
        Ok(ValidatedSiteCreate {
            domain,
            aliases,
            runtime_kind: self.runtime_kind,
            nginx_version,
            php_version,
            memory_limit_mb,
            cpus,
        })
    }
}

impl SiteRuntimeUpdate {
    /// Applies the update on top of `site`, returning the validated target state.
    pub fn apply_to(&self, site: &Site) -> Result<Site, SiteError> {
        if self.nginx_version.is_none()
            && self.php_version.is_none()
            && self.memory_limit_mb.is_none()
            && self.cpus.is_none()
            && self.aliases.is_none()
        {
            return Err(SiteError::InvalidRuntime("no changes requested".into()));
        }
        let nginx = self.nginx_version.as_deref().unwrap_or(&site.nginx_version);
        let php = self.php_version.as_deref().or(site.php_version.as_deref());
        let (nginx_version, php_version) = validated_versions(site.runtime_kind, Some(nginx), php)?;
        let memory_limit_mb = self.memory_limit_mb.unwrap_or(site.memory_limit_mb);
        let cpus = self.cpus.unwrap_or(site.cpus);
        validate_resources(memory_limit_mb, cpus)?;
        let aliases = match &self.aliases {
            Some(raw) => normalize_aliases(&site.domain, raw)?,
            None => site.aliases.clone(),
        };
        let mut next = site.clone();
        next.nginx_version = nginx_version;
        next.php_version = php_version;
        next.memory_limit_mb = memory_limit_mb;
        next.cpus = cpus;
        next.aliases = aliases;
        Ok(next)
    }
}

/// Progress sink used by drivers; jobs forward each line to the live log stream.
pub type LogFn<'a> = &'a (dyn Fn(&str) + Send + Sync);

#[async_trait]
pub trait SiteRuntimeDriver: Send + Sync {
    /// Whether the backend can run right now (e.g. the Docker daemon answers).
    async fn available(&self) -> bool;
    /// Lays out files, pulls images, starts the stack and registers the proxy route.
    async fn create_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError>;
    async fn start_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError>;
    async fn stop_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError>;
    async fn restart_site(&self, site: &Site, log: LogFn<'_>) -> Result<(), SiteError>;
    /// Moves `current` to the runtime described by `target`, rolling back on failure.
    async fn switch_runtime(
        &self,
        current: &Site,
        target: &Site,
        log: LogFn<'_>,
    ) -> Result<(), SiteError>;
    /// Current operator-editable configuration (defaults when nothing was saved yet).
    async fn read_config(&self, site: &Site) -> Result<SiteConfig, SiteError>;
    /// Validates and applies `config`; on any failure the previous files are restored.
    async fn apply_config(
        &self,
        site: &Site,
        config: &SiteConfig,
        log: LogFn<'_>,
    ) -> Result<(), SiteError>;
    /// Last `max_lines` lines of one of the site's logs (empty when it does not exist yet).
    async fn read_logs(
        &self,
        site: &Site,
        kind: LogKind,
        max_lines: usize,
    ) -> Result<String, SiteError>;
    /// Removes the stack and the proxy route; document root is kept unless `purge_files`.
    async fn delete_site(
        &self,
        site: &Site,
        purge_files: bool,
        log: LogFn<'_>,
    ) -> Result<(), SiteError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_domains() {
        assert_eq!(normalize_domain("Example.COM").unwrap(), "example.com");
        assert_eq!(normalize_domain("example.com.").unwrap(), "example.com");
        assert_eq!(
            normalize_domain("a-b.sub.example.co.uk").unwrap(),
            "a-b.sub.example.co.uk"
        );
        assert_eq!(
            normalize_domain("bücher.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            normalize_domain("xn--bcher-kva.example").unwrap(),
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn rejects_unsafe_or_malformed_domains() {
        let long_label = format!("{}.com", "a".repeat(64));
        let long_name = format!("{}.com", ["abcdefghi"; 30].join("."));
        for bad in [
            "",
            ".",
            "localhost",
            "example",
            "exa mple.com",
            " example.com",
            "example.com ",
            "example..com",
            "example.com..",
            "-bad.example.com",
            "bad-.example.com",
            "*.example.com",
            "ex_ample.com",
            "example.com/../etc",
            "example.com;rm -rf /",
            "example.com\nHost: evil",
            "exa$mple.com",
            "1.2.3.4",
            "127.0.0.1",
            "a\u{0}b.com",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(
                matches!(normalize_domain(bad), Err(SiteError::InvalidDomain(_))),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn site_ids_are_strict() {
        assert!(is_valid_site_id(&new_site_id()));
        for bad in [
            "",
            "abc",
            "ABCDEF012345",
            "../../etc/pa",
            "abcdef01234g",
            "abcdef0123456",
        ] {
            assert!(!is_valid_site_id(bad), "{bad:?}");
        }
    }

    fn req(kind: RuntimeKind) -> SiteCreateRequest {
        SiteCreateRequest {
            domain: "Example.com".into(),
            aliases: Vec::new(),
            runtime_kind: kind,
            nginx_version: None,
            php_version: None,
            memory_limit_mb: None,
            cpus: None,
        }
    }

    #[test]
    fn create_request_applies_defaults_and_normalizes() {
        let v = req(RuntimeKind::PhpNginx).validate().unwrap();
        assert_eq!(v.domain, "example.com");
        assert_eq!(v.nginx_version, catalog::DEFAULT_NGINX_VERSION);
        assert_eq!(v.php_version.as_deref(), Some(catalog::DEFAULT_PHP_VERSION));
        assert_eq!(
            (v.memory_limit_mb, v.cpus),
            (DEFAULT_MEMORY_MB, DEFAULT_CPUS)
        );
        let s = req(RuntimeKind::Static).validate().unwrap();
        assert_eq!(s.php_version, None);
    }

    #[test]
    fn create_request_rejects_bad_runtimes_and_limits() {
        let mut r = req(RuntimeKind::PhpNginx);
        r.php_version = Some("7.4".into());
        assert!(matches!(r.validate(), Err(SiteError::InvalidRuntime(_))));
        let mut r = req(RuntimeKind::PhpNginx);
        r.nginx_version = Some("latest".into());
        assert!(matches!(r.validate(), Err(SiteError::InvalidRuntime(_))));
        let mut r = req(RuntimeKind::Static);
        r.php_version = Some("8.3".into());
        assert!(matches!(r.validate(), Err(SiteError::InvalidRuntime(_))));
        for mem in [0, 63, 8193] {
            let mut r = req(RuntimeKind::Static);
            r.memory_limit_mb = Some(mem);
            assert!(
                matches!(r.validate(), Err(SiteError::InvalidResources(_))),
                "mem {mem}"
            );
        }
        for cpus in [0.0, 0.05, 9.0, f32::NAN, f32::INFINITY, -1.0] {
            let mut r = req(RuntimeKind::Static);
            r.cpus = Some(cpus);
            assert!(
                matches!(r.validate(), Err(SiteError::InvalidResources(_))),
                "cpus {cpus}"
            );
        }
    }

    fn site() -> Site {
        Site {
            id: new_site_id(),
            domain: "example.com".into(),
            aliases: Vec::new(),
            runtime_kind: RuntimeKind::PhpNginx,
            nginx_version: "1.26".into(),
            php_version: Some("8.3".into()),
            local_port: 18000,
            memory_limit_mb: 256,
            cpus: 0.5,
            ssl_enabled: false,
            status: SiteStatus::Running,
            last_error: None,
            created_at: "t".into(),
            updated_at: "t".into(),
        }
    }

    #[test]
    fn runtime_update_switches_versions_independently() {
        let s = site();
        let php_only = SiteRuntimeUpdate {
            php_version: Some("8.4".into()),
            ..Default::default()
        };
        let t = php_only.apply_to(&s).unwrap();
        assert_eq!(
            (t.nginx_version.as_str(), t.php_version.as_deref()),
            ("1.26", Some("8.4"))
        );
        let nginx_only = SiteRuntimeUpdate {
            nginx_version: Some("1.24".into()),
            ..Default::default()
        };
        let t = nginx_only.apply_to(&s).unwrap();
        assert_eq!(
            (t.nginx_version.as_str(), t.php_version.as_deref()),
            ("1.24", Some("8.3"))
        );
    }

    #[test]
    fn runtime_update_rejects_invalid_requests() {
        let s = site();
        assert!(SiteRuntimeUpdate::default().apply_to(&s).is_err());
        let bad_php = SiteRuntimeUpdate {
            php_version: Some("5.6".into()),
            ..Default::default()
        };
        assert!(matches!(
            bad_php.apply_to(&s),
            Err(SiteError::InvalidRuntime(_))
        ));
        let mut st = site();
        st.runtime_kind = RuntimeKind::Static;
        st.php_version = None;
        let php_on_static = SiteRuntimeUpdate {
            php_version: Some("8.3".into()),
            ..Default::default()
        };
        assert!(matches!(
            php_on_static.apply_to(&st),
            Err(SiteError::InvalidRuntime(_))
        ));
        let bad_mem = SiteRuntimeUpdate {
            memory_limit_mb: Some(1),
            ..Default::default()
        };
        assert!(matches!(
            bad_mem.apply_to(&s),
            Err(SiteError::InvalidResources(_))
        ));
    }

    #[test]
    fn enums_round_trip_through_strings() {
        for k in [RuntimeKind::Static, RuntimeKind::PhpNginx] {
            assert_eq!(RuntimeKind::parse(k.as_str()), Some(k));
        }
        for s in [
            SiteStatus::Creating,
            SiteStatus::Running,
            SiteStatus::Stopped,
            SiteStatus::Updating,
            SiteStatus::Error,
        ] {
            assert_eq!(SiteStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(RuntimeKind::parse("x"), None);
        assert_eq!(SiteStatus::parse("x"), None);
    }

    #[test]
    fn aliases_are_normalized_deduped_and_bounded() {
        let mut r = req(RuntimeKind::Static);
        r.aliases = vec![
            "WWW.Example.com.".into(),
            "Shop.Example.com".into(),
            "www.example.com".into(),
        ];
        let v = r.validate().unwrap();
        assert_eq!(v.aliases, vec!["www.example.com", "shop.example.com"]);

        let mut same = req(RuntimeKind::Static);
        same.aliases = vec!["EXAMPLE.com.".into()];
        assert!(matches!(same.validate(), Err(SiteError::InvalidDomain(_))));

        let mut bad = req(RuntimeKind::Static);
        bad.aliases = vec!["not a domain".into()];
        assert!(matches!(bad.validate(), Err(SiteError::InvalidDomain(_))));

        let mut max_ok = req(RuntimeKind::Static);
        max_ok.aliases = (0..MAX_ALIASES)
            .map(|i| format!("a{i}.example.com"))
            .collect();
        assert_eq!(max_ok.validate().unwrap().aliases.len(), MAX_ALIASES);

        let mut too_many = req(RuntimeKind::Static);
        too_many.aliases = (0..=MAX_ALIASES)
            .map(|i| format!("a{i}.example.com"))
            .collect();
        assert!(matches!(
            too_many.validate(),
            Err(SiteError::InvalidDomain(_))
        ));
    }

    #[test]
    fn runtime_update_validates_and_updates_aliases() {
        let s = site();
        let upd = SiteRuntimeUpdate {
            aliases: Some(vec!["WWW.Example.com".into(), "api.example.com".into()]),
            ..Default::default()
        };
        let next = upd.apply_to(&s).unwrap();
        assert_eq!(next.aliases, vec!["www.example.com", "api.example.com"]);

        let clear = SiteRuntimeUpdate {
            aliases: Some(Vec::new()),
            ..Default::default()
        };
        assert!(clear.apply_to(&next).unwrap().aliases.is_empty());

        let same_as_primary = SiteRuntimeUpdate {
            aliases: Some(vec!["Example.COM".into()]),
            ..Default::default()
        };
        assert!(matches!(
            same_as_primary.apply_to(&s),
            Err(SiteError::InvalidDomain(_))
        ));
    }
}
