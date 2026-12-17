//! Creates the database record of a new site together with its loopback port, serialized with
//! the App Store's port allocation so the two can never hand out the same port.

use super::{Site, SiteError, SiteStatus, SitesDatabase, ValidatedSiteCreate};
use crate::api::apps::{
    find_available_localhost_port_excluding, used_proxy_ports, PORT_ALLOC_LOCK,
};
use crate::proxy::ProxyDatabase;

pub fn site_route_app_id(site_id: &str) -> String {
    format!("site-{site_id}")
}

/// Rejects a domain that already belongs to a site or to any proxy route, allocates a free
/// loopback port, and stores the site as `creating`.
pub fn register_site(
    db: &SitesDatabase,
    proxy: &ProxyDatabase,
    request: &ValidatedSiteCreate,
) -> Result<Site, SiteError> {
    // Held until the row is stored (no `.await` inside), like the App Store install path.
    let _guard = PORT_ALLOC_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let route_taken = proxy
        .get_route_by_domain(&request.domain)
        .map_err(|e| SiteError::Storage(e.to_string()))?
        .is_some();
    if route_taken || db.get_by_domain(&request.domain)?.is_some() {
        return Err(SiteError::DuplicateDomain(request.domain.clone()));
    }

    let mut reserved = used_proxy_ports(proxy);
    reserved.extend(db.used_ports()?);
    let local_port = find_available_localhost_port_excluding(&reserved)
        .map_err(|e| SiteError::Driver(e.to_string()))?;

    let now = chrono::Utc::now().to_rfc3339();
    let site = Site {
        id: super::new_site_id(),
        domain: request.domain.clone(),
        runtime_kind: request.runtime_kind,
        nginx_version: request.nginx_version.clone(),
        php_version: request.php_version.clone(),
        local_port,
        memory_limit_mb: request.memory_limit_mb,
        cpus: request.cpus,
        ssl_enabled: false,
        status: SiteStatus::Creating,
        last_error: None,
        created_at: now.clone(),
        updated_at: now,
    };
    db.insert(&site)?;
    Ok(site)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::ProxyRoute;
    use crate::sites::{RuntimeKind, SiteCreateRequest};

    fn request(domain: &str) -> ValidatedSiteCreate {
        SiteCreateRequest {
            domain: domain.into(),
            runtime_kind: RuntimeKind::PhpNginx,
            nginx_version: None,
            php_version: None,
            memory_limit_mb: None,
            cpus: None,
        }
        .validate()
        .unwrap()
    }

    #[test]
    fn registers_unique_sites_with_distinct_ports() {
        let db = SitesDatabase::new_in_memory().unwrap();
        let proxy = ProxyDatabase::new_in_memory().unwrap();
        let a = register_site(&db, &proxy, &request("a.example.com")).unwrap();
        let b = register_site(&db, &proxy, &request("b.example.com")).unwrap();
        assert_ne!(a.local_port, b.local_port);
        assert_eq!(a.status, SiteStatus::Creating);
        assert_eq!(db.list().unwrap().len(), 2);
    }

    #[test]
    fn duplicate_site_domain_conflicts() {
        let db = SitesDatabase::new_in_memory().unwrap();
        let proxy = ProxyDatabase::new_in_memory().unwrap();
        register_site(&db, &proxy, &request("a.example.com")).unwrap();
        assert_eq!(
            register_site(&db, &proxy, &request("A.Example.com")),
            Err(SiteError::DuplicateDomain("a.example.com".into()))
        );
    }

    #[test]
    fn domain_already_routed_by_an_app_conflicts() {
        let db = SitesDatabase::new_in_memory().unwrap();
        let proxy = ProxyDatabase::new_in_memory().unwrap();
        proxy
            .create_or_update_route(&ProxyRoute {
                id: "r1".into(),
                app_id: "nextcloud".into(),
                domain: Some("cloud.example.com".into()),
                path_prefix: None,
                target_url: "http://127.0.0.1:18000".into(),
                websocket_support: true,
                created_at: "t".into(),
            })
            .unwrap();
        assert!(matches!(
            register_site(&db, &proxy, &request("cloud.example.com")),
            Err(SiteError::DuplicateDomain(_))
        ));
        assert!(db.list().unwrap().is_empty(), "nothing stored on conflict");
    }

    #[test]
    fn skips_ports_reserved_by_proxy_routes() {
        let db = SitesDatabase::new_in_memory().unwrap();
        let proxy = ProxyDatabase::new_in_memory().unwrap();
        let first = register_site(&db, &proxy, &request("a.example.com")).unwrap();
        proxy
            .create_or_update_route(&ProxyRoute {
                id: "r2".into(),
                app_id: "x".into(),
                domain: None,
                path_prefix: Some("/apps/x".into()),
                target_url: format!("http://127.0.0.1:{}", first.local_port + 1),
                websocket_support: true,
                created_at: "t".into(),
            })
            .unwrap();
        let second = register_site(&db, &proxy, &request("b.example.com")).unwrap();
        assert_ne!(second.local_port, first.local_port + 1);
        assert_ne!(second.local_port, first.local_port);
    }
}
