//! Curated runtime catalog. User input never becomes an image tag: only versions from these
//! allowlists are accepted, and image names are built from them here.

use serde::Serialize;

pub const NGINX_VERSIONS: &[&str] = &["1.24", "1.26", "1.27"];
pub const PHP_VERSIONS: &[&str] = &["8.1", "8.2", "8.3", "8.4"];
pub const DEFAULT_NGINX_VERSION: &str = "1.26";
pub const DEFAULT_PHP_VERSION: &str = "8.3";

pub fn is_allowed_nginx_version(version: &str) -> bool {
    NGINX_VERSIONS.contains(&version)
}

pub fn is_allowed_php_version(version: &str) -> bool {
    PHP_VERSIONS.contains(&version)
}

pub fn nginx_image(version: &str) -> Option<String> {
    is_allowed_nginx_version(version).then(|| format!("nginx:{version}-alpine"))
}

pub fn php_fpm_image(version: &str) -> Option<String> {
    is_allowed_php_version(version).then(|| format!("php:{version}-fpm-alpine"))
}

/// Catalog as exposed by `GET /api/sites/runtimes`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RuntimeCatalog {
    pub nginx: Vec<&'static str>,
    pub php: Vec<&'static str>,
    pub default_nginx: &'static str,
    pub default_php: &'static str,
}

impl RuntimeCatalog {
    pub fn current() -> Self {
        Self {
            nginx: NGINX_VERSIONS.to_vec(),
            php: PHP_VERSIONS.to_vec(),
            default_nginx: DEFAULT_NGINX_VERSION,
            default_php: DEFAULT_PHP_VERSION,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlists_accept_only_curated_versions() {
        for v in NGINX_VERSIONS {
            assert!(is_allowed_nginx_version(v));
        }
        for v in PHP_VERSIONS {
            assert!(is_allowed_php_version(v));
        }
        for bad in [
            "",
            "latest",
            "1.26.1",
            "1.26-alpine",
            "8.3; rm -rf /",
            "8",
            "../8.3",
            " 8.3",
            "8.0",
        ] {
            assert!(!is_allowed_php_version(bad), "php {bad:?}");
            assert!(!is_allowed_nginx_version(bad), "nginx {bad:?}");
        }
        assert!(!is_allowed_nginx_version("8.3"));
        assert!(!is_allowed_php_version("1.26"));
    }

    #[test]
    fn images_are_built_only_from_allowlisted_versions() {
        assert_eq!(nginx_image("1.26").as_deref(), Some("nginx:1.26-alpine"));
        assert_eq!(php_fpm_image("8.4").as_deref(), Some("php:8.4-fpm-alpine"));
        assert_eq!(nginx_image("evil/image:tag"), None);
        assert_eq!(php_fpm_image("latest"), None);
    }

    #[test]
    fn defaults_are_in_the_catalog() {
        assert!(is_allowed_nginx_version(DEFAULT_NGINX_VERSION));
        assert!(is_allowed_php_version(DEFAULT_PHP_VERSION));
        let c = RuntimeCatalog::current();
        assert!(c.nginx.contains(&c.default_nginx) && c.php.contains(&c.default_php));
    }
}
