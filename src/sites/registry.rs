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

fn check_domain_available(
    db: &SitesDatabase,
    proxy: &ProxyDatabase,
    domain: &str,
    exclude_site_id: Option<&str>,
) -> Result<(), SiteError> {
    if let Some(route) = proxy
        .get_route_by_domain(domain)
        .map_err(|e| SiteError::Storage(e.to_string()))?
    {
        let owned_by_site = exclude_site_id.is_some_and(|id| {
            let base = site_route_app_id(id);
            route.app_id == base || route.app_id.starts_with(&format!("{base}-alias-"))
        });
        if !owned_by_site {
            return Err(SiteError::DuplicateDomain(domain.to_string()));
        }
    }
    if let Some(existing) = db.get_by_domain_or_alias(domain)? {
        if exclude_site_id != Some(existing.id.as_str()) {
            return Err(SiteError::DuplicateDomain(domain.to_string()));
        }
    }
    Ok(())
}

/// Ensures every alias is unused by any other site or proxy route.
pub fn ensure_aliases_available(
    db: &SitesDatabase,
    proxy: &ProxyDatabase,
    site_id: &str,
    aliases: &[String],
) -> Result<(), SiteError> {
    for alias in aliases {
        check_domain_available(db, proxy, alias, Some(site_id))?;
    }
    Ok(())
}

/// Rejects a domain (or any alias) that already belongs to a site or to any proxy route,
/// allocates a free loopback port, and stores the site as `creating`.
pub fn register_site(
    db: &SitesDatabase,
    proxy: &ProxyDatabase,
    request: &ValidatedSiteCreate,
) -> Result<Site, SiteError> {
    // Held until the row is stored (no `.await` inside), like the App Store install path.
    let _guard = PORT_ALLOC_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    check_domain_available(db, proxy, &request.domain, None)?;
    for alias in &request.aliases {
        check_domain_available(db, proxy, alias, None)?;
    }

    let mut reserved = used_proxy_ports(proxy);
    reserved.extend(db.used_ports()?);
    let local_port = find_available_localhost_port_excluding(&reserved)
        .map_err(|e| SiteError::Driver(e.to_string()))?;

    let now = chrono::Utc::now().to_rfc3339();
    let site = Site {
        id: super::new_site_id(),
        domain: request.domain.clone(),
        aliases: request.aliases.clone(),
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
            aliases: Vec::new(),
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

    #[test]
    fn alias_collisions_are_rejected_against_sites_and_proxy_routes() {
        let db = SitesDatabase::new_in_memory().unwrap();
        let proxy = ProxyDatabase::new_in_memory().unwrap();

        let mut req_a = request("a.example.com");
        req_a.aliases = vec!["www.a.example.com".into()];
        let site_a = register_site(&db, &proxy, &req_a).unwrap();

        // New site whose primary domain matches site_a's alias.
        assert_eq!(
            register_site(&db, &proxy, &request("www.a.example.com")),
            Err(SiteError::DuplicateDomain("www.a.example.com".into()))
        );

        // New site whose alias matches site_a's primary domain or alias.
        let mut req_b = request("b.example.com");
        req_b.aliases = vec!["a.example.com".into()];
        assert_eq!(
            register_site(&db, &proxy, &req_b),
            Err(SiteError::DuplicateDomain("a.example.com".into()))
        );
        req_b.aliases = vec!["www.a.example.com".into()];
        assert_eq!(
            register_site(&db, &proxy, &req_b),
            Err(SiteError::DuplicateDomain("www.a.example.com".into()))
        );

        // Updating site_a's own alias keeps it allowed even if proxy route exists for site_a.
        proxy
            .create_or_update_route(&ProxyRoute {
                id: "r1".into(),
                app_id: format!("{}-alias-0", site_route_app_id(&site_a.id)),
                domain: Some("www.a.example.com".into()),
                path_prefix: None,
                target_url: format!("http://127.0.0.1:{}", site_a.local_port),
                websocket_support: true,
                created_at: "t".into(),
            })
            .unwrap();
        assert!(
            ensure_aliases_available(&db, &proxy, &site_a.id, &["www.a.example.com".into()])
                .is_ok()
        );

        // Colliding with an app's proxy route is rejected.
        proxy
            .create_or_update_route(&ProxyRoute {
                id: "r2".into(),
                app_id: "cloud".into(),
                domain: Some("cloud.example.com".into()),
                path_prefix: None,
                target_url: "http://127.0.0.1:18050".into(),
                websocket_support: true,
                created_at: "t".into(),
            })
            .unwrap();
        assert_eq!(
            ensure_aliases_available(&db, &proxy, &site_a.id, &["cloud.example.com".into()]),
            Err(SiteError::DuplicateDomain("cloud.example.com".into()))
        );
    }
}
