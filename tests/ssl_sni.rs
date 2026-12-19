use std::sync::Arc;

use actix_web::{
    http::{header, StatusCode},
    test::{self, TestRequest},
    web, App,
};
use async_trait::async_trait;
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use tempfile::TempDir;

use wadm::api::auth::Claims;
use wadm::api::sites::SitesState;
use wadm::audit::AuditLogger;
use wadm::auth::UserRole;
use wadm::middleware::Auth;
use wadm::proxy::ProxyDatabase;
use wadm::sites::{
    LogFn, LogKind, RuntimeKind, Site, SiteConfig, SiteError, SiteRuntimeDriver, SiteStatus,
    SitesDatabase,
};
use wadm::ssl::generator::generate_self_signed_to_paths;
use wadm::ssl::tls::{build_sni_server_config, SniCertResolver};
use wadm::ssl::{CertMetaUpdate, DomainCertificate, SslDatabase};

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn mint(username: &str, role: UserRole) -> String {
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: username.to_owned(),
        role,
        iat: usize::try_from(now).unwrap_or(0),
        exp: usize::try_from(now + 3600).unwrap_or(0),
        jti: Some(uuid::Uuid::new_v4().to_string()),
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(wadm::api::auth::JWT_SECRET.as_slice()),
    )
    .expect("encode jwt")
}

struct NoopDriver;

#[async_trait]
impl SiteRuntimeDriver for NoopDriver {
    async fn available(&self) -> bool {
        true
    }
    async fn create_site(&self, _site: &Site, _log: LogFn<'_>) -> Result<(), SiteError> {
        Ok(())
    }
    async fn start_site(&self, _site: &Site, _log: LogFn<'_>) -> Result<(), SiteError> {
        Ok(())
    }
    async fn stop_site(&self, _site: &Site, _log: LogFn<'_>) -> Result<(), SiteError> {
        Ok(())
    }
    async fn restart_site(&self, _site: &Site, _log: LogFn<'_>) -> Result<(), SiteError> {
        Ok(())
    }
    async fn switch_runtime(
        &self,
        _current: &Site,
        _target: &Site,
        _log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        Ok(())
    }
    async fn read_config(&self, _site: &Site) -> Result<SiteConfig, SiteError> {
        Ok(SiteConfig {
            php: Default::default(),
            custom_nginx: String::new(),
        })
    }
    async fn apply_config(
        &self,
        _site: &Site,
        _config: &SiteConfig,
        _log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        Ok(())
    }
    async fn read_logs(
        &self,
        _site: &Site,
        _kind: LogKind,
        _lines: usize,
    ) -> Result<String, SiteError> {
        Ok(String::new())
    }
    async fn delete_site(
        &self,
        _site: &Site,
        _purge: bool,
        _log: LogFn<'_>,
    ) -> Result<(), SiteError> {
        Ok(())
    }
}

/// Runs a ClientHello/ServerHello handshake exchange against `server_cfg` and
/// returns the DER bytes of the leaf certificate presented by the server.
fn negotiated_leaf_cert_der(server_cfg: Arc<rustls::ServerConfig>, sni: &str) -> Vec<u8> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut root_store = rustls::RootCertStore::empty();
    let mut client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store.clone())
        .with_no_client_auth();
    // Skip chain verification since we only inspect the certificate selected via SNI.
    #[derive(Debug)]
    struct AcceptAnyCert;
    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    client_cfg
        .dangerous()
        .set_certificate_verifier(Arc::new(AcceptAnyCert));
    let _ = &mut root_store;

    let server_name = ServerName::try_from(sni.to_string()).expect("valid server name");
    let mut client =
        rustls::ClientConnection::new(Arc::new(client_cfg), server_name).expect("client conn");
    let mut server = rustls::ServerConnection::new(server_cfg).expect("server conn");

    // Exchange TLS records in memory until the client has seen the server certificate.
    let mut buf = Vec::new();
    for _ in 0..8 {
        buf.clear();
        if client.wants_write() {
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut reader = buf.as_slice();
                let _ = server.read_tls(&mut reader);
                let _ = server.process_new_packets();
            }
        }
        buf.clear();
        if server.wants_write() {
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut reader = buf.as_slice();
                let _ = client.read_tls(&mut reader);
                let _ = client.process_new_packets();
            }
        }
        if let Some(certs) = client.peer_certificates() {
            return certs[0].as_ref().to_vec();
        }
    }
    panic!("server did not present a certificate for SNI '{sni}'");
}

fn cert_der(path: &std::path::Path) -> Vec<u8> {
    wadm::ssl::tls::load_certs(path).expect("load cert")[0]
        .as_ref()
        .to_vec()
}

#[test]
fn sni_resolver_exact_wildcard_fallback_and_hot_reload() {
    let dir = TempDir::new().expect("tempdir");
    let db = SslDatabase::new(dir.path().join("wadm.db")).expect("ssl db");

    let def_cert = dir.path().join("default.pem");
    let def_key = dir.path().join("default.key");
    generate_self_signed_to_paths(Some("panel.example.com"), def_cert.clone(), def_key.clone())
        .expect("default cert");

    let exact_cert = dir.path().join("exact.pem");
    let exact_key = dir.path().join("exact.key");
    generate_self_signed_to_paths(
        Some("app.example.com"),
        exact_cert.clone(),
        exact_key.clone(),
    )
    .expect("exact cert");

    let wild_cert = dir.path().join("wild.pem");
    let wild_key = dir.path().join("wild.key");
    generate_self_signed_to_paths(
        Some("*.sub.example.com"),
        wild_cert.clone(),
        wild_key.clone(),
    )
    .expect("wildcard cert");

    let now = Utc::now().to_rfc3339();
    db.upsert_certificate(&DomainCertificate {
        id: "exact-1".into(),
        domain: "app.example.com".into(),
        mode: "self_signed".into(),
        email: None,
        cert_path: exact_cert.to_string_lossy().into(),
        key_path: exact_key.to_string_lossy().into(),
        issuer: Some("WADM Self-Signed CA".into()),
        expires_at: None,
        challenge: "http-01".into(),
        auto_renew: true,
        created_at: now.clone(),
        updated_at: now.clone(),
    })
    .expect("upsert exact");

    db.upsert_certificate(&DomainCertificate {
        id: "wild-1".into(),
        domain: "*.sub.example.com".into(),
        mode: "self_signed".into(),
        email: None,
        cert_path: wild_cert.to_string_lossy().into(),
        key_path: wild_key.to_string_lossy().into(),
        issuer: Some("WADM Self-Signed CA".into()),
        expires_at: None,
        challenge: "http-01".into(),
        auto_renew: true,
        created_at: now.clone(),
        updated_at: now.clone(),
    })
    .expect("upsert wildcard");

    // Broken DB entry must be skipped without breaking TLS.
    db.upsert_certificate(&DomainCertificate {
        id: "broken-1".into(),
        domain: "broken.example.com".into(),
        mode: "custom_cert".into(),
        email: None,
        cert_path: dir.path().join("missing.pem").to_string_lossy().into(),
        key_path: dir.path().join("missing.key").to_string_lossy().into(),
        issuer: None,
        expires_at: None,
        challenge: "http-01".into(),
        auto_renew: false,
        created_at: now.clone(),
        updated_at: now.clone(),
    })
    .expect("upsert broken");

    let resolver = Arc::new(SniCertResolver::new());
    let loaded = resolver
        .reload_from_db(&db, &def_cert, &def_key)
        .expect("reload");
    assert_eq!(loaded, 2);

    let server_cfg = Arc::new(build_sni_server_config(resolver.clone()).expect("server cfg"));

    // Exact match (case-insensitive)
    assert_eq!(
        negotiated_leaf_cert_der(server_cfg.clone(), "APP.example.com"),
        cert_der(&exact_cert)
    );
    // Single-label wildcard match
    assert_eq!(
        negotiated_leaf_cert_der(server_cfg.clone(), "api.sub.example.com"),
        cert_der(&wild_cert)
    );
    // Multi-label does NOT match *.sub.example.com -> falls back to default
    assert_eq!(
        negotiated_leaf_cert_der(server_cfg.clone(), "a.b.sub.example.com"),
        cert_der(&def_cert)
    );
    // Unmatched domain -> falls back to default
    assert_eq!(
        negotiated_leaf_cert_der(server_cfg.clone(), "other.example.org"),
        cert_der(&def_cert)
    );

    // Hot-reload picks up a newly added cert without rebuilding ServerConfig
    let new_cert = dir.path().join("new.pem");
    let new_key = dir.path().join("new.key");
    generate_self_signed_to_paths(Some("other.example.org"), new_cert.clone(), new_key.clone())
        .expect("new cert");
    db.upsert_certificate(&DomainCertificate {
        id: "new-1".into(),
        domain: "other.example.org".into(),
        mode: "self_signed".into(),
        email: None,
        cert_path: new_cert.to_string_lossy().into(),
        key_path: new_key.to_string_lossy().into(),
        issuer: Some("WADM Self-Signed CA".into()),
        expires_at: None,
        challenge: "http-01".into(),
        auto_renew: true,
        created_at: now.clone(),
        updated_at: now,
    })
    .expect("upsert new");

    let loaded_after = resolver
        .reload_from_db(&db, &def_cert, &def_key)
        .expect("hot reload");
    assert_eq!(loaded_after, 3);
    assert_eq!(
        negotiated_leaf_cert_der(server_cfg, "other.example.org"),
        cert_der(&new_cert)
    );
}

#[actix_web::test]
async fn ssl_certificates_api_auth_validation_crud_and_site_ssl_coverage() {
    let _guard = ENV_LOCK.lock().await;
    let dir = TempDir::new().expect("tempdir");
    let prev_data_dir = std::env::var("WADM_DATA_DIR").ok();
    std::env::set_var("WADM_DATA_DIR", dir.path());

    let db_path = dir.path().join("wadm.db");
    let ssl_db = Arc::new(SslDatabase::new(db_path.clone()).expect("ssl db"));
    let audit = Arc::new(AuditLogger::new(db_path.clone()).expect("audit"));
    let sites_db = Arc::new(SitesDatabase::new(db_path.clone()).expect("sites db"));
    let proxy_db = Arc::new(ProxyDatabase::new(db_path).expect("proxy db"));
    let sites_state = SitesState::new(sites_db.clone(), proxy_db, Arc::new(NoopDriver));
    let resolver = Arc::new(SniCertResolver::new());

    // Prepare a default panel cert so ssl_config can be enabled.
    let (def_cert, def_key) = wadm::ssl::get_cert_paths();
    generate_self_signed_to_paths(Some("panel.example.com"), def_cert.clone(), def_key.clone())
        .expect("default cert");
    ssl_db
        .update_certificate(&CertMetaUpdate {
            mode: "self_signed",
            domain: Some("panel.example.com"),
            email: None,
            cert_path: &def_cert.to_string_lossy(),
            key_path: &def_key.to_string_lossy(),
            issuer: "WADM Self-Signed CA",
            expires_at: None,
        })
        .expect("update panel cert");
    ssl_db.set_enabled(true, false).expect("enable ssl");

    // Seed a site whose domain will be covered by a domain certificate.
    let site = Site {
        id: "abcdef012345".into(),
        domain: "blog.example.com".into(),
        aliases: Vec::new(),
        runtime_kind: RuntimeKind::Static,
        nginx_version: "1.26".into(),
        php_version: None,
        local_port: 19001,
        memory_limit_mb: 256,
        cpus: 0.5,
        ssl_enabled: false,
        status: SiteStatus::Running,
        last_error: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
    };
    sites_db.insert(&site).expect("insert site");

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(ssl_db.clone()))
            .app_data(web::Data::new(audit))
            .app_data(web::Data::new(sites_state))
            .app_data(web::Data::new(resolver.clone()))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let viewer = mint("viewer1", UserRole::Viewer);
    let operator = mint("op1", UserRole::Operator);
    let admin = mint("admin1", UserRole::Admin);

    // 401 unauthenticated
    let req = TestRequest::get().uri("/api/ssl/certificates").to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 200 Viewer can list
    let req = TestRequest::get()
        .uri("/api/ssl/certificates")
        .insert_header((header::AUTHORIZATION, format!("Bearer {viewer}")))
        .to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status(), StatusCode::OK);
    let list: Vec<Value> = test::read_body_json(res).await;
    assert!(list.is_empty());

    // 403 Viewer & Operator cannot POST
    for tok in [&viewer, &operator] {
        let req = TestRequest::post()
            .uri("/api/ssl/certificates")
            .insert_header((header::AUTHORIZATION, format!("Bearer {tok}")))
            .set_json(json!({ "domain": "blog.example.com", "mode": "self_signed" }))
            .to_request();
        assert_eq!(
            test::call_service(&app, req).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    // 400 validation errors
    let req = TestRequest::post()
        .uri("/api/ssl/certificates")
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin}")))
        .set_json(json!({ "domain": "../bad", "mode": "self_signed" }))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        StatusCode::BAD_REQUEST
    );

    let req = TestRequest::post()
        .uri("/api/ssl/certificates")
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin}")))
        .set_json(json!({ "domain": "blog.example.com", "mode": "unknown" }))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        StatusCode::BAD_REQUEST
    );

    // 400 custom_cert missing PEMs
    let req = TestRequest::post()
        .uri("/api/ssl/certificates")
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin}")))
        .set_json(json!({ "domain": "blog.example.com", "mode": "custom_cert" }))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        StatusCode::BAD_REQUEST
    );

    // 201 Admin creates self-signed domain cert
    let req = TestRequest::post()
        .uri("/api/ssl/certificates")
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin}")))
        .set_json(json!({ "domain": "Blog.Example.COM.", "mode": "self_signed" }))
        .to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created: DomainCertificate = test::read_body_json(res).await;
    assert_eq!(created.domain, "blog.example.com");
    assert_eq!(created.mode, "self_signed");
    assert!(std::path::Path::new(&created.cert_path).exists());
    assert!(std::path::Path::new(&created.key_path).exists());

    // Site's ssl_enabled is now true (both via DB sync and effective GET)
    let req = TestRequest::get()
        .uri("/api/sites/abcdef012345")
        .insert_header((header::AUTHORIZATION, format!("Bearer {viewer}")))
        .to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status(), StatusCode::OK);
    let site_json: Value = test::read_body_json(res).await;
    assert_eq!(site_json["ssl_enabled"], json!(true));

    // Also verify effective ssl_enabled when DB column is false while domain cert exists.
    sites_db
        .set_ssl_enabled("abcdef012345", false)
        .expect("reset flag");
    let req = TestRequest::get()
        .uri("/api/sites")
        .insert_header((header::AUTHORIZATION, format!("Bearer {viewer}")))
        .to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status(), StatusCode::OK);
    let sites_json: Vec<Value> = test::read_body_json(res).await;
    assert_eq!(sites_json[0]["ssl_enabled"], json!(true));

    // 403 Operator cannot DELETE
    let req = TestRequest::delete()
        .uri(&format!("/api/ssl/certificates/{}", created.id))
        .insert_header((header::AUTHORIZATION, format!("Bearer {operator}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        StatusCode::FORBIDDEN
    );

    // 404 deleting nonexistent id
    let req = TestRequest::delete()
        .uri("/api/ssl/certificates/does-not-exist")
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        StatusCode::NOT_FOUND
    );

    // 200 Admin deletes domain cert; files removed and site ssl_enabled synced back to false.
    let req = TestRequest::delete()
        .uri(&format!("/api/ssl/certificates/{}", created.id))
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin}")))
        .to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!std::path::Path::new(&created.cert_path).exists());
    assert!(!std::path::Path::new(&created.key_path).exists());

    let req = TestRequest::get()
        .uri("/api/sites/abcdef012345")
        .insert_header((header::AUTHORIZATION, format!("Bearer {viewer}")))
        .to_request();
    let res = test::call_service(&app, req).await;
    let site_json: Value = test::read_body_json(res).await;
    assert_eq!(site_json["ssl_enabled"], json!(false));

    // Restore env var
    match prev_data_dir {
        Some(v) => std::env::set_var("WADM_DATA_DIR", v),
        None => std::env::remove_var("WADM_DATA_DIR"),
    }
}

#[actix_web::test]
async fn per_domain_letsencrypt_validation_wildcard_and_missing_dns_provider() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("wadm.db");
    let ssl_db = Arc::new(SslDatabase::new(db_path.clone()).expect("ssl db"));
    let audit = Arc::new(AuditLogger::new(db_path.clone()).expect("audit"));
    let jobs = wadm::jobs::JobManager::new(Arc::new(
        wadm::jobs::JobDatabase::new(db_path).expect("jobs db"),
    ));

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(ssl_db))
            .app_data(web::Data::new(audit))
            .app_data(web::Data::new(jobs))
            .service(web::scope("/api").wrap(Auth).configure(wadm::api::config)),
    )
    .await;

    let admin = mint("admin1", UserRole::Admin);

    // Wildcard with per_domain=true and http-01 (default or explicit) -> 400
    for body in [
        json!({
            "domain": "*.example.com",
            "email": "ops@example.com",
            "per_domain": true
        }),
        json!({
            "domain": "*.example.com",
            "email": "ops@example.com",
            "challenge": "http-01",
            "per_domain": true
        }),
    ] {
        let req = TestRequest::post()
            .uri("/api/ssl/letsencrypt")
            .insert_header((header::AUTHORIZATION, format!("Bearer {admin}")))
            .set_json(body)
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    // dns-01 with per_domain=true and no connected DNS provider -> 409
    let req = TestRequest::post()
        .uri("/api/ssl/letsencrypt")
        .insert_header((header::AUTHORIZATION, format!("Bearer {admin}")))
        .set_json(json!({
            "domain": "*.example.com",
            "email": "ops@example.com",
            "challenge": "dns-01",
            "per_domain": true
        }))
        .to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
}

#[test]
fn domain_renewal_requests_selects_due_lets_encrypt_domain_certs() {
    use wadm::ssl::renewal::{domain_renewal_requests, RenewalRequest};
    use wadm::ssl::AcmeChallengeKind;

    let now = 1_700_000_000;
    let make = |id: &str,
                domain: &str,
                mode: &str,
                email: Option<&str>,
                challenge: &str,
                auto_renew: bool,
                expires_at: Option<i64>| DomainCertificate {
        id: id.into(),
        domain: domain.into(),
        mode: mode.into(),
        email: email.map(str::to_string),
        cert_path: "/tmp/c.pem".into(),
        key_path: "/tmp/k.pem".into(),
        issuer: Some("Let's Encrypt".into()),
        expires_at,
        challenge: challenge.into(),
        auto_renew,
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    };

    let certs = vec![
        make(
            "1",
            "api.example.com",
            "lets_encrypt",
            Some("ops@example.com"),
            "http-01",
            true,
            Some(now + 12 * 86400),
        ),
        make(
            "2",
            "*.example.com",
            "lets_encrypt",
            Some("dns@example.com"),
            "dns-01",
            true,
            Some(now + 3 * 86400),
        ),
        make(
            "3",
            "fresh.example.com",
            "lets_encrypt",
            Some("ops@example.com"),
            "http-01",
            true,
            Some(now + 40 * 86400),
        ),
        make(
            "4",
            "self.example.com",
            "self_signed",
            Some("ops@example.com"),
            "http-01",
            true,
            Some(now + 3 * 86400),
        ),
        make(
            "5",
            "paused.example.com",
            "lets_encrypt",
            Some("ops@example.com"),
            "http-01",
            false,
            Some(now + 3 * 86400),
        ),
        make(
            "6",
            "nomail.example.com",
            "lets_encrypt",
            None,
            "http-01",
            true,
            Some(now + 3 * 86400),
        ),
    ];

    assert_eq!(
        domain_renewal_requests(&certs, now),
        vec![
            RenewalRequest {
                domain: "api.example.com".into(),
                email: "ops@example.com".into(),
                challenge: AcmeChallengeKind::Http01,
                per_domain: true,
            },
            RenewalRequest {
                domain: "*.example.com".into(),
                email: "dns@example.com".into(),
                challenge: AcmeChallengeKind::Dns01,
                per_domain: true,
            },
        ]
    );
}
