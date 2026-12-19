use actix_web::{web, App, HttpResponse, HttpServer};
use std::sync::Mutex;
use sysinfo::{Networks, System};

use wadm::api::auth::load_auth_store;
use wadm::api::monitor::AppState;
use wadm::middleware::Auth;
use wadm::{
    api, audit, auth, cluster, dns, drivers, health_check, jobs, plugins, proxy, sites, ssl,
};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(String::as_str) == Some("korgan") {
        match wadm::korgan::cli::run_from_args(&args[1..]).await {
            Ok(0) => return Ok(()),
            Ok(code) => std::process::exit(code),
            Err(err) => {
                eprintln!("fatal: {err}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("WADM - Modern Linux Web Administration Panel");
        println!("Version: {}", env!("CARGO_PKG_VERSION"));
        println!();
        println!("Usage:");
        println!("  wadm [OPTIONS]");
        println!("  wadm korgan <COMMAND>");
        println!();
        println!("Commands:");
        println!("  korgan                Manage Korgan IAM (status, bootstrap, audit, user)");
        println!();
        println!("Options:");
        println!("  --agent               Run in Cluster Node Agent mode (WebSocket tunnel)");
        println!("  --hub-url <URL>       Hub WebSocket tunnel URL (default: ws://localhost:8168/api/cluster/tunnel)");
        println!("  --token <TOKEN>       Cluster node authentication token");
        println!("  --name <NAME>         Friendly name for this cluster node");
        println!("  -v, --version         Print version information");
        println!("  -h, --help            Print this help message");
        return Ok(());
    }

    if args.iter().any(|a| a == "--version" || a == "-v") {
        println!("wadm {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    if args.iter().any(|a| a == "--agent" || a == "agent") {
        api::logs::init();
        let mut hub_url = std::env::var("WADM_HUB_URL")
            .unwrap_or_else(|_| "ws://localhost:8168/api/cluster/tunnel".to_string());
        let mut token = std::env::var("WADM_AGENT_TOKEN").unwrap_or_default();
        let mut name = std::env::var("WADM_NODE_NAME").ok();

        let mut i = 1;
        while i < args.len() {
            if args[i] == "--agent" || args[i] == "agent" {
                i += 1;
                continue;
            } else if args[i] == "--hub-url" && i + 1 < args.len() {
                hub_url = args[i + 1].clone();
                i += 2;
                continue;
            } else if args[i] == "--token" && i + 1 < args.len() {
                token = args[i + 1].clone();
                i += 2;
                continue;
            } else if args[i] == "--name" && i + 1 < args.len() {
                name = Some(args[i + 1].clone());
                i += 2;
                continue;
            } else {
                eprintln!("error: unexpected argument '{}'", args[i]);
                std::process::exit(2);
            }
        }

        cluster::agent::run_agent(hub_url, token, name).await;
        return Ok(());
    }

    if args.len() > 1 {
        eprintln!(
            "error: unexpected argument '{}'\n\nRun 'wadm --help' or 'wadm korgan --help' for usage.",
            args[1]
        );
        std::process::exit(2);
    }

    api::logs::init();

    let port = resolve_wadm_port_from(std::env::var("WADM_PORT").ok().as_deref());
    log::info!("Starting WADM server on port {}", port);

    log::info!("Serving embedded web UI assets (Single-Binary mode active)");

    let sys = System::new_all();
    let networks = Networks::new_with_refreshed_list();
    let (metrics_sender, _) = tokio::sync::broadcast::channel::<api::monitor::SystemStats>(32);
    let app_state = web::Data::new(AppState {
        sys: Mutex::new(sys),
        networks: Mutex::new(networks),
        metrics_sender,
    });

    api::monitor::start_telemetry_loop(app_state.clone());

    let db_path = jobs::get_wadm_db_path();
    log::info!("Initializing SQLite database at: {:?}", db_path);
    let job_db = std::sync::Arc::new(
        jobs::JobDatabase::new(db_path.clone()).expect("Failed to initialize SQLite database"),
    );

    let ssl_db = std::sync::Arc::new(
        ssl::SslDatabase::new(db_path.clone()).expect("Failed to initialize SSL database"),
    );
    let ssl_db_data = web::Data::new(ssl_db.clone());

    let dns_service = dns::service::DnsService::open(&db_path)
        .expect("Failed to initialize DNS credential store");
    let dns_service_data = web::Data::new(dns_service.clone());

    let challenge_store = ssl::create_challenge_store();
    let challenge_store_data = web::Data::new(challenge_store.clone());

    let (cert_path, key_path) = ssl::get_cert_paths();
    let sni_resolver = std::sync::Arc::new(ssl::tls::SniCertResolver::new());
    match sni_resolver.reload_from_db(&ssl_db, &cert_path, &key_path) {
        Ok(count) => log::info!("Loaded {count} domain TLS certificate(s) into SNI resolver"),
        Err(e) => log::warn!("Failed to initialize SNI certificate resolver: {e}"),
    }
    let sni_resolver_data = web::Data::new(sni_resolver.clone());

    let job_manager =
        jobs::JobManager::new_with_ssl(job_db, challenge_store.clone(), ssl_db.clone());
    job_manager.attach_sni_resolver(sni_resolver.clone());
    let job_manager_data = web::Data::new(job_manager.clone());

    // Start auto-renewal daemon
    ssl::renewal::start_renewal_daemon(ssl_db.clone(), job_manager, dns_service.clone());

    let user_db = std::sync::Arc::new(
        auth::UserDatabase::new(db_path.clone()).expect("Failed to initialize User database"),
    );
    let user_db_data = web::Data::new(user_db);

    let audit_logger = std::sync::Arc::new(
        audit::AuditLogger::new(db_path.clone()).expect("Failed to initialize Audit database"),
    );
    dns_service.attach_audit(audit_logger.clone());
    let audit_logger_data = web::Data::new(audit_logger);

    let cluster_db = std::sync::Arc::new(
        cluster::ClusterDatabase::new(db_path.clone())
            .expect("Failed to initialize Cluster database"),
    );
    let cluster_db_data = web::Data::new(cluster_db.clone());

    let ui_prefs_db = std::sync::Arc::new(
        api::ui::UiPreferencesDatabase::new(db_path.clone())
            .expect("Failed to initialize UI preferences database"),
    );
    let ui_prefs_db_data = web::Data::new(ui_prefs_db);

    let sites_db = std::sync::Arc::new(
        sites::SitesDatabase::new(db_path.clone()).expect("Failed to initialize Sites database"),
    );

    let proxy_db = std::sync::Arc::new(
        proxy::ProxyDatabase::new(db_path).expect("Failed to initialize Proxy database"),
    );
    let proxy_db_data = web::Data::new(proxy_db.clone());

    let sites_root = wadm::korgan::config::resolve_data_dir().join("sites");
    if let Err(e) = std::fs::create_dir_all(&sites_root) {
        log::warn!("Could not create sites directory {:?}: {}", sites_root, e);
    }
    let sites_driver_mode = sites::host_driver::SitesDriverMode::from_env();
    let container_driver: std::sync::Arc<dyn sites::SiteRuntimeDriver> =
        std::sync::Arc::new(sites::container_driver::ContainerSiteDriver::new(
            sites_root.clone(),
            sites_db.clone(),
            proxy_db.clone(),
        ));
    let host_driver: std::sync::Arc<dyn sites::SiteRuntimeDriver> =
        std::sync::Arc::new(sites::host_driver::HostFpmSiteDriver::new(
            sites_root.clone(),
            sites_db.clone(),
            proxy_db.clone(),
        ));
    let selected_driver: std::sync::Arc<dyn sites::SiteRuntimeDriver> = match sites_driver_mode {
        sites::host_driver::SitesDriverMode::Container => {
            log::info!("Sites runtime driver: container (WADM_SITES_DRIVER=container)");
            container_driver
        }
        sites::host_driver::SitesDriverMode::Host => {
            log::info!(
                "Sites runtime driver: host-native nginx + php-fpm (WADM_SITES_DRIVER=host)"
            );
            host_driver
        }
        sites::host_driver::SitesDriverMode::Auto => {
            log::info!("Sites runtime driver: auto (container with host-native fallback)");
            std::sync::Arc::new(sites::host_driver::AutoSiteDriver::new(
                container_driver,
                host_driver,
            ))
        }
    };
    let sites_state = api::sites::SitesState::new(sites_db, proxy_db.clone(), selected_driver)
        .with_sites_root(sites_root);
    let recovered = sites_state.recover_interrupted();
    if recovered > 0 {
        log::warn!("Marked {recovered} interrupted site operation(s) as failed");
    }
    let sites_state_data = web::Data::new(sites_state);

    let cluster_manager = cluster::ClusterManager::new(cluster_db.clone());
    let cluster_manager_data = web::Data::new(cluster_manager.clone());

    cluster::hub::start_heartbeat_auditor(cluster_manager, cluster_db);

    let loaded_auth_store = load_auth_store();
    if loaded_auth_store.is_none() {
        wadm::api::auth::announce_setup_token();
    }
    let auth_store = web::Data::new(Mutex::new(loaded_auth_store));

    let app_config = web::Data::new(Mutex::new(api::config::load_config()));

    let driver_registry = web::Data::new(drivers::DriverRegistry::detect_and_init());

    let plugin_manager = std::sync::Arc::new(plugins::PluginManager::default_instance());
    let plugin_manager_data = web::Data::new(plugin_manager.clone());

    let plugin_store = std::sync::Arc::new(plugins::PluginStore::new());
    let plugin_store_data = web::Data::new(plugin_store.clone());

    let korgan_runtime = wadm::korgan::KorganRuntime::start()
        .await
        .map_err(|e| std::io::Error::other(format!("Failed to initialize Korgan runtime: {e}")))?;
    let korgan_state_data = web::Data::new(korgan_runtime.state());
    let korgan_context_data = web::Data::new(korgan_runtime.context());
    let korgan_bridge = wadm::korgan::KorganBridge::new(&korgan_runtime.state())
        .map_err(|e| std::io::Error::other(format!("Failed to build Korgan HTTP router: {e}")))?;
    let korgan_bridge_data = web::Data::new(korgan_bridge);
    let korgan_cors_origins = korgan_runtime
        .state()
        .settings()
        .server
        .cors_allowed_origins
        .clone();

    let server = HttpServer::new(move || {
        let cors = wadm::korgan::build_cors(Some(&korgan_cors_origins));

        App::new()
            .app_data(app_state.clone())
            .app_data(auth_store.clone())
            .app_data(app_config.clone())
            .app_data(job_manager_data.clone())
            .app_data(driver_registry.clone())
            .app_data(plugin_manager_data.clone())
            .app_data(plugin_store_data.clone())
            .app_data(user_db_data.clone())
            .app_data(audit_logger_data.clone())
            .app_data(cluster_db_data.clone())
            .app_data(cluster_manager_data.clone())
            .app_data(ssl_db_data.clone())
            .app_data(sni_resolver_data.clone())
            .app_data(dns_service_data.clone())
            .app_data(challenge_store_data.clone())
            .app_data(proxy_db_data.clone())
            .app_data(ui_prefs_db_data.clone())
            .app_data(sites_state_data.clone())
            .app_data(korgan_state_data.clone())
            .app_data(korgan_context_data.clone())
            .app_data(korgan_bridge_data.clone())
            .wrap(cors)
            .wrap(
                actix_web::middleware::DefaultHeaders::new()
                    .add(("X-Content-Type-Options", "nosniff"))
                    .add(("X-Frame-Options", "DENY"))
                    .add(("Referrer-Policy", "strict-origin-when-cross-origin"))
                    .add((
                        "Permissions-Policy",
                        "geolocation=(), microphone=(), camera=()",
                    )),
            )
            .wrap(actix_web::middleware::Logger::new("REQ|%m|%U|%s"))
            .route("/api/health", web::get().to(health_check))
            .route(
                "/.well-known/acme-challenge/{token}",
                web::get().to(api::ssl::acme_challenge_handler),
            )
            .configure(wadm::korgan::bridge::configure_routes)
            .service(
                web::scope("/api")
                    .wrap(Auth)
                    .configure(api::config)
                    // Unknown API paths must not fall through to the SPA's index.html.
                    .default_service(web::to(|| async {
                        HttpResponse::NotFound().json(serde_json::json!({
                            "error": "Not Found"
                        }))
                    })),
            )
            .service(
                web::resource(["/apps/{app_id}", "/apps/{app_id}/{tail:.*}"])
                    .route(web::route().to(proxy::proxy_subpath_handler)),
            )
            .default_service(web::to(proxy::proxy_domain_or_static_handler))
    });

    let ssl_config = ssl_db.get_config().unwrap_or_default();
    let ssl_active = ssl_config.enabled && cert_path.exists() && key_path.exists();

    let server_res = if ssl_active {
        match ssl::tls::build_sni_server_config(sni_resolver.clone()) {
            Ok(tls_config) => {
                log::info!(
                    "TLS enabled: Starting HTTPS server on port {}",
                    ssl_config.https_port
                );

                if ssl_config.force_https {
                    let redirect_https_port = ssl_config.https_port;
                    let chal_store_clone = challenge_store.clone();
                    let http_p = ssl_config.http_port;
                    std::thread::spawn(move || {
                        let sys = actix_web::rt::System::new();
                        sys.block_on(async move {
                            let res = HttpServer::new(move || {
                                let chal_data = web::Data::new(chal_store_clone.clone());
                                App::new()
                                    .app_data(chal_data)
                                    .route(
                                        "/.well-known/acme-challenge/{token}",
                                        web::get().to(api::ssl::acme_challenge_handler),
                                    )
                                    .default_service(web::to(move |req: actix_web::HttpRequest| {
                                        let host_str = req.connection_info().host().to_string();
                                        let host_without_port =
                                            host_str.split(':').next().unwrap_or("localhost");
                                        let uri_str = req
                                            .uri()
                                            .path_and_query()
                                            .map(|pq| pq.as_str())
                                            .unwrap_or("");
                                        let target = format!(
                                            "https://{}:{}{}",
                                            host_without_port, redirect_https_port, uri_str
                                        );
                                        async move {
                                            HttpResponse::MovedPermanently()
                                                .append_header((
                                                    actix_web::http::header::LOCATION,
                                                    target,
                                                ))
                                                .finish()
                                        }
                                    }))
                            })
                            .bind(("0.0.0.0", http_p));

                            match res {
                                Ok(srv) => {
                                    log::info!("Started HTTP redirect listener on port {}", http_p);
                                    let _ = srv.run().await;
                                }
                                Err(e) => {
                                    log::warn!(
                                        "Could not bind HTTP redirect server on port {}: {}. Continuing with HTTPS only.",
                                        http_p,
                                        e
                                    );
                                }
                            }
                        });
                    });
                }

                match server.bind_rustls_0_23(("0.0.0.0", ssl_config.https_port), tls_config) {
                    Ok(bound) => bound.run().await,
                    Err(e) => Err(e),
                }
            }
            Err(e) => {
                log::error!(
                    "Failed to initialize TLS config: {}. Falling back to HTTP on port {}",
                    e,
                    port
                );
                match server.bind(("0.0.0.0", port)) {
                    Ok(bound) => bound.run().await,
                    Err(e) => Err(e),
                }
            }
        }
    } else {
        log::info!("Starting WADM in HTTP mode on port {}", port);
        match server.bind(("0.0.0.0", port)) {
            Ok(bound) => bound.run().await,
            Err(e) => Err(e),
        }
    };

    korgan_runtime.shutdown().await;
    plugin_manager.shutdown_all().await;
    server_res
}

fn resolve_wadm_port_from(raw: Option<&str>) -> u16 {
    raw.and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8168)
}

#[cfg(test)]
mod tests {
    use super::resolve_wadm_port_from;

    #[test]
    fn wadm_port_defaults_to_8168_and_parses_valid_values() {
        assert_eq!(resolve_wadm_port_from(None), 8168);
        assert_eq!(resolve_wadm_port_from(Some("")), 8168);
        assert_eq!(resolve_wadm_port_from(Some("0")), 8168);
        assert_eq!(resolve_wadm_port_from(Some("not-a-port")), 8168);
        assert_eq!(resolve_wadm_port_from(Some("9090")), 9090);
        assert_eq!(resolve_wadm_port_from(Some(" 8170 ")), 8170);
    }
}
