use actix_web::{web, HttpResponse, Responder};
use log::info;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::TcpListener;
use std::sync::Arc;

use crate::apps::manifest::get_app_templates;
use crate::audit::AuditLogger;
use crate::auth::AuthenticatedUser;
use crate::drivers::error::AppError;
use crate::drivers::firewall::FirewallRuleRequest;
use crate::drivers::DriverRegistry;
use crate::proxy::{ProxyDatabase, ProxyRoute};

pub fn is_port_available(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// Serialises "pick a port + register its proxy route" so concurrent installs
/// cannot be handed the same port.
pub(crate) static PORT_ALLOC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn find_available_localhost_port() -> Result<u16, AppError> {
    find_available_localhost_port_excluding(&HashSet::new())
}

/// Ports already claimed by registered proxy routes (the app may not be running yet,
/// so a bind test alone would hand the same port out twice).
pub(crate) fn used_proxy_ports(proxy_db: &ProxyDatabase) -> HashSet<u16> {
    proxy_db
        .list_routes()
        .unwrap_or_default()
        .iter()
        .filter_map(|r| {
            r.target_url
                .rsplit(':')
                .next()?
                .trim_end_matches('/')
                .parse()
                .ok()
        })
        .collect()
}

pub fn find_available_localhost_port_excluding(reserved: &HashSet<u16>) -> Result<u16, AppError> {
    // Search within private localhost block 18000..=18999
    for port in 18000..=18999 {
        if !reserved.contains(&port) && is_port_available(port) {
            return Ok(port);
        }
    }
    // Fallback: ephemeral OS-assigned loopback port
    for _ in 0..32 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| {
            AppError::ExecutionFailed(format!("Failed to bind local loopback port: {}", e))
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?
            .port();
        if !reserved.contains(&port) {
            return Ok(port);
        }
    }
    Err(AppError::ExecutionFailed(
        "No free loopback port available".to_string(),
    ))
}

/// Undo a failed or aborted install: drop the proxy route and, if this install created the
/// app directory, remove it (with the generated credentials). A pre-existing install
/// directory is left alone so a failed re-install cannot destroy a working app.
pub fn rollback_install(
    proxy_db: &ProxyDatabase,
    app_id: &str,
    app_dir: &std::path::Path,
    fresh: bool,
) {
    let _ = proxy_db.delete_route_by_app_id(app_id);
    if fresh {
        let _ = fs::remove_dir_all(app_dir);
    }
}

fn generate_secure_password() -> String {
    use rand::Rng;
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..20)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Validates and normalizes an optional domain string for safe interpolation into
/// Docker Compose YAML templates. `None` when missing or invalid.
fn parse_compose_domain(domain: Option<&str>) -> Option<String> {
    let trimmed = domain?.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host = without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let valid = !(host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'));
    valid.then_some(host)
}

/// Like [`parse_compose_domain`], falling back to `"example.com"` for templates
/// where the domain is cosmetic.
fn sanitize_compose_domain(domain: Option<&str>) -> String {
    parse_compose_domain(domain).unwrap_or_else(|| "example.com".to_string())
}

/// The mail server's mail domain must be real: DNS records and the container's
/// identity are derived from it, so a silent `example.com` would be wrong.
fn require_mail_domain(domain: Option<&str>) -> Option<String> {
    parse_compose_domain(domain).filter(|d| d.contains('.'))
}

pub fn is_valid_app_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('.')
        && !id.starts_with('-')
        && !id.contains('/')
        && !id.contains('\\')
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn get_apps_dir() -> std::path::PathBuf {
    if let Ok(data_dir) = std::env::var("WADM_DATA_DIR") {
        return std::path::PathBuf::from(data_dir).join("apps");
    }
    let system_dir = std::path::Path::new("/var/lib/wadm/apps");
    if system_dir.exists() || std::fs::create_dir_all(system_dir).is_ok() {
        system_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_default()
            .join("data")
            .join("apps")
    }
}

pub async fn list_apps() -> impl Responder {
    HttpResponse::Ok().json(get_app_templates())
}

#[derive(Debug, Deserialize)]
pub struct AppInstallRequest {
    pub id: String,
    #[serde(default = "default_access_mode")]
    pub access_mode: String, // "path" | "subdomain" | "none"
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub allow_exposed_ports: bool,
    #[serde(default)]
    pub approved_ports: Vec<u16>,
}

fn default_access_mode() -> String {
    "path".to_string()
}

#[derive(Serialize)]
pub struct AppCredentialsResponse {
    pub id: String,
    pub credentials: Option<String>,
    pub installed: bool,
    pub access_url: Option<String>,
    pub access_mode: Option<String>,
    pub internal_port: Option<u16>,
}

/// Reverse-proxy access info (url, mode, internal port) for an installed app.
fn route_access_info(
    proxy_db: &ProxyDatabase,
    id: &str,
) -> (Option<String>, Option<String>, Option<u16>) {
    match proxy_db.get_route_by_app_id(id) {
        Ok(Some(route)) => {
            let port = route
                .target_url
                .rsplit(':')
                .next()
                .and_then(|p| p.parse::<u16>().ok());
            if let Some(ref d) = route.domain {
                (
                    Some(format!("https://{}", d)),
                    Some("subdomain".to_string()),
                    port,
                )
            } else if let Some(ref p) = route.path_prefix {
                let normalized = if p.ends_with('/') {
                    p.clone()
                } else {
                    format!("{}/", p)
                };
                (Some(normalized), Some("path".to_string()), port)
            } else {
                (None, None, port)
            }
        }
        _ => (None, None, None),
    }
}

#[derive(Serialize)]
pub struct AppStatusEntry {
    pub id: String,
    pub installed: bool,
    pub access_url: Option<String>,
    pub access_mode: Option<String>,
    pub internal_port: Option<u16>,
}

/// Install state of every catalog app in one request. Unlike `/credentials`
/// this carries no secrets, so any authenticated role may read it.
pub async fn list_app_status(proxy_db: web::Data<Arc<ProxyDatabase>>) -> impl Responder {
    let apps_dir = get_apps_dir();
    let entries: Vec<AppStatusEntry> = get_app_templates()
        .into_iter()
        .map(|t| {
            let installed = apps_dir.join(&t.id).join("docker-compose.yml").exists();
            let (access_url, access_mode, internal_port) = if installed {
                route_access_info(&proxy_db, &t.id)
            } else {
                (None, None, None)
            };
            AppStatusEntry {
                id: t.id,
                installed,
                access_url,
                access_mode,
                internal_port,
            }
        })
        .collect();
    HttpResponse::Ok().json(entries)
}

pub async fn get_app_credentials(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    proxy_db: web::Data<Arc<ProxyDatabase>>,
    path: web::Path<String>,
) -> impl Responder {
    let id = path.into_inner();

    if user.require_admin().is_err() {
        audit.log_denied(
            &user,
            "APP_CREDENTIALS",
            Some(&id),
            Some("Requires Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    if !is_valid_app_id(&id) {
        return HttpResponse::BadRequest().json("Invalid app identifier");
    }

    let apps_dir = get_apps_dir();
    let creds_file = apps_dir.join(&id).join("credentials.txt");
    let compose_file = apps_dir.join(&id).join("docker-compose.yml");
    let installed = compose_file.exists();

    let (access_url, access_mode, internal_port) = route_access_info(&proxy_db, &id);

    audit.log(
        &user.username,
        user.role.as_str(),
        "APP_CREDENTIALS",
        Some(&id),
        &user.client_ip,
        "SUCCESS",
        None,
    );

    let credentials = if creds_file.exists() {
        fs::read_to_string(&creds_file).ok()
    } else {
        None
    };

    HttpResponse::Ok().json(AppCredentialsResponse {
        id,
        credentials,
        installed,
        access_url,
        access_mode,
        internal_port,
    })
}

#[derive(Deserialize)]
pub struct UninstallQuery {
    /// Remove the files even when `docker compose down` failed.
    #[serde(default)]
    pub force: bool,
}

pub async fn uninstall_app(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    proxy_db: web::Data<Arc<ProxyDatabase>>,
    path: web::Path<String>,
    query: web::Query<UninstallQuery>,
) -> impl Responder {
    let id = path.into_inner();

    if user.require_admin().is_err() {
        audit.log_denied(
            &user,
            "APP_UNINSTALL",
            Some(&id),
            Some("Requires Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    if !is_valid_app_id(&id) {
        return HttpResponse::BadRequest().json("Invalid app identifier");
    }

    // Tear down Docker containers first, then clean files and the proxy route
    let apps_dir = get_apps_dir();
    let app_dir = apps_dir.join(&id);

    if !app_dir.exists() {
        return HttpResponse::NotFound().json("App not found or not installed");
    }

    let dir_clone = app_dir.clone();
    let success = actix_web::web::block(move || {
        let mut cmd1 = crate::api::docker::docker_compose_v1_command(&["down", "-v"]);
        cmd1.current_dir(&dir_clone);
        if cmd1.output().map(|o| o.status.success()).unwrap_or(false) {
            return true;
        }

        let mut cmd2 = crate::api::docker::docker_command(&["compose", "down", "-v"]);
        cmd2.current_dir(&dir_clone);
        cmd2.output().map(|o| o.status.success()).unwrap_or(false)
    })
    .await
    .unwrap_or(false);

    if !success && !query.force {
        // Deleting the compose file now would orphan running containers/volumes that can
        // no longer be managed from the panel. Keep everything so the user can retry.
        audit.log(
            &user.username,
            user.role.as_str(),
            "APP_UNINSTALL",
            Some(&id),
            &user.client_ip,
            "FAILED",
            Some("Container teardown failed; app files kept (retry or use force=true)"),
        );
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "Container teardown failed; the app was not removed. Check that Docker is reachable and retry, or pass force=true to delete the files anyway."
        }));
    }

    let _ = proxy_db.delete_route_by_app_id(&id);
    let _ = fs::remove_dir_all(&app_dir);

    audit.log(
        &user.username,
        user.role.as_str(),
        "APP_UNINSTALL",
        Some(&id),
        &user.client_ip,
        if success { "SUCCESS" } else { "PARTIAL" },
        if success {
            Some("Containers stopped and filesystem purged")
        } else {
            Some("Forced: teardown failed, files removed; containers may remain")
        },
    );

    HttpResponse::Ok().json(format!(
        "App {} uninstalled and reverse proxy route purged",
        id
    ))
}

pub async fn install_app(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    registry: web::Data<DriverRegistry>,
    proxy_db: web::Data<Arc<ProxyDatabase>>,
    body: web::Json<AppInstallRequest>,
    job_manager: web::Data<Arc<crate::api::jobs::JobManager>>,
) -> impl Responder {
    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "APP_INSTALL",
            Some(&body.id),
            Some("Requires Operator or Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    if !is_valid_app_id(&body.id) {
        return HttpResponse::BadRequest().json("Invalid app identifier");
    }

    let templates = get_app_templates();
    let template = match templates.into_iter().find(|t| t.id == body.id) {
        Some(t) => t,
        None => return HttpResponse::NotFound().json("App template not found"),
    };

    if template.id == "mailserver" && require_mail_domain(body.domain.as_deref()).is_none() {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "A valid domain is required",
            "message": "Enter the domain your mail will use, for example example.com."
        }));
    }

    // ------------------------------------------------------------------------
    // STRICT SECURITY POLICY: Non-HTTP / External Ports Consent Verification
    // ------------------------------------------------------------------------
    if !template.ports.exposed_network_ports.is_empty() {
        let required_ports: Vec<u16> = template
            .ports
            .exposed_network_ports
            .iter()
            .map(|p| p.port)
            .collect();
        let unapproved = !body.approved_ports.is_empty()
            && required_ports
                .iter()
                .any(|p| !body.approved_ports.contains(p));

        if !body.allow_exposed_ports || unapproved {
            let port_summary: Vec<String> = template
                .ports
                .exposed_network_ports
                .iter()
                .map(|p| format!("{}/{} ({})", p.port, p.protocol, p.reason))
                .collect();

            audit.log(
                &user.username,
                user.role.as_str(),
                "APP_INSTALL_BLOCKED",
                Some(&template.id),
                &user.client_ip,
                "REJECTED",
                Some("Missing explicit user consent for external ports"),
            );

            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "External Port Authorization Required",
                "message": format!(
                    "Application '{}' requires opening external network port(s): {}. Explicit authorization is mandatory before proceeding.",
                    template.name,
                    port_summary.join(", ")
                ),
                "required_ports": template.ports.exposed_network_ports
            }));
        }

        // User explicitly consented to opening external firewall ports
        for p in &template.ports.exposed_network_ports {
            let rule = format!("allow {}/{}", p.port, p.protocol.to_lowercase());
            let rule_req = FirewallRuleRequest { rule };
            if let Err(e) = registry.firewall.add_rule(&rule_req).await {
                log::warn!("Failed to auto-add firewall rule for {}: {}", p.port, e);
            }
            audit.log(
                &user.username,
                user.role.as_str(),
                "APP_PORT_AUTHORIZED",
                Some(&template.id),
                &user.client_ip,
                "SUCCESS",
                Some(&format!(
                    "User authorized opening external port {}/{} for '{}' ({})",
                    p.port, p.protocol, template.name, p.reason
                )),
            );
        }
    }

    // ------------------------------------------------------------------------
    // ZERO PORT EXPOSURE: Localhost Loopback Port & Reverse Proxy Setup
    // ------------------------------------------------------------------------
    let mut assigned_internal_port = None;
    let mut access_url = None;

    if template.ports.internal_web_port.is_some() {
        // Hold the allocation lock until the route is stored (no `.await` inside).
        let _alloc_guard = PORT_ALLOC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let internal_port =
            match find_available_localhost_port_excluding(&used_proxy_ports(&proxy_db)) {
                Ok(p) => p,
                Err(e) => {
                    log::error!("Failed to allocate available loopback port: {}", e);
                    return HttpResponse::InternalServerError()
                        .json("Failed to allocate local port on 127.0.0.1");
                }
            };
        assigned_internal_port = Some(internal_port);

        let (domain, path_prefix, url_display) = if body.access_mode == "subdomain" {
            if let Some(ref raw_domain) = body.domain {
                let d = raw_domain.trim().to_lowercase();
                (Some(d.clone()), None, format!("https://{}", d))
            } else {
                let p = format!("/apps/{}", template.id);
                let display = format!("/apps/{}/", template.id);
                (None, Some(p), display)
            }
        } else {
            let p = format!("/apps/{}", template.id);
            let display = format!("/apps/{}/", template.id);
            (None, Some(p), display)
        };
        access_url = Some(url_display);

        let route = ProxyRoute {
            id: uuid::Uuid::new_v4().to_string(),
            app_id: template.id.clone(),
            domain,
            path_prefix,
            target_url: format!("http://127.0.0.1:{}", internal_port),
            websocket_support: true,
            created_at: chrono::Utc::now().to_rfc3339(),
        };

        if let Err(e) = proxy_db.create_or_update_route(&route) {
            log::error!("Failed to register reverse proxy route: {}", e);
            return HttpResponse::InternalServerError()
                .json("Failed to configure reverse proxy route");
        }
    }

    let wadm_dir = get_apps_dir();
    if !wadm_dir.exists() {
        let _ = fs::create_dir_all(&wadm_dir);
    }

    let app_dir = wadm_dir.join(&template.id);
    let fresh_install = !app_dir.exists();
    if fresh_install {
        let _ = fs::create_dir_all(&app_dir);
    }

    let secure_pwd = generate_secure_password();
    let compose_domain = if template.id == "mailserver" {
        require_mail_domain(body.domain.as_deref()).unwrap_or_else(|| "example.com".to_string())
    } else {
        sanitize_compose_domain(body.domain.as_deref())
    };
    let mut customized_compose = template
        .compose_template
        .replace("{{SECURE_PASSWORD}}", &secure_pwd)
        .replace("{{DOMAIN}}", &compose_domain);

    if let Some(internal_port) = assigned_internal_port {
        customized_compose =
            customized_compose.replace("{{INTERNAL_PORT}}", &internal_port.to_string());
    }

    let compose_file = app_dir.join("docker-compose.yml");
    if let Err(e) = fs::write(&compose_file, &customized_compose) {
        rollback_install(&proxy_db, &template.id, &app_dir, fresh_install);
        return HttpResponse::InternalServerError()
            .json(format!("Failed to write compose file: {}", e));
    }

    // Save generated credentials
    let creds_file = app_dir.join("credentials.txt");
    let creds_content = format!(
        "Generated Password: {}\nGenerated At: {}\nAccess URL: {}\n",
        secure_pwd,
        chrono::Utc::now(),
        access_url.clone().unwrap_or_else(|| "N/A".to_string())
    );
    let _ = fs::write(&creds_file, creds_content);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o600));
    }

    info!(
        "Enqueuing app deployment job for {} via JobManager...",
        template.name
    );

    let job_res = job_manager
        .enqueue_job(
            "app_install",
            crate::api::jobs::JobTaskPayload::AppInstall {
                app_id: template.id.clone(),
                app_name: template.name.clone(),
                app_dir: app_dir.clone(),
                _secure_pwd: secure_pwd.clone(),
                proxy_db: proxy_db.get_ref().clone(),
                fresh_install,
            },
        )
        .await;

    match job_res {
        Ok(job_id) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "APP_INSTALL",
                Some(&template.id),
                &user.client_ip,
                "ACCEPTED",
                Some(&format!("Enqueued job {}", job_id)),
            );

            HttpResponse::Accepted().json(serde_json::json!({
                "job_id": job_id,
                "status": "accepted",
                "message": format!("Deployment of {} initiated via JobManager", template.name),
                "access_url": access_url
            }))
        }
        Err(e) => {
            log::error!("Failed to enqueue app install: {}", e);
            rollback_install(&proxy_db, &template.id, &app_dir, fresh_install);
            audit.log(
                &user.username,
                user.role.as_str(),
                "APP_INSTALL",
                Some(&template.id),
                &user.client_ip,
                "FAILED",
                Some(&e),
            );
            HttpResponse::InternalServerError().json("Failed to queue app installation")
        }
    }
}

/// Adds the DKIM config volume to an installed mail stack's compose file.
/// `Ok(None)` when it is already there; `Err` for a layout we do not recognise.
fn add_config_volume(compose: &str) -> Result<Option<String>, ()> {
    if compose.contains("/tmp/docker-mailserver") {
        return Ok(None);
    }
    let mut lines: Vec<String> = compose.lines().map(str::to_string).collect();
    let logs = lines
        .iter()
        .position(|l| l.trim() == "- maillogs:/var/log/mail")
        .ok_or(())?;
    // The top-level declaration has no indentation (service-level `volumes:` does).
    let declaration = lines.iter().position(|l| l == "volumes:").ok_or(())?;
    let indent: String = lines[logs]
        .chars()
        .take_while(|c| c.is_whitespace())
        .collect();
    let mount = format!("{indent}- maildconfig:/tmp/docker-mailserver");
    // Insert the later line first so the earlier index stays valid.
    if declaration > logs {
        lines.insert(declaration + 1, "  maildconfig:".to_string());
        lines.insert(logs + 1, mount);
    } else {
        lines.insert(logs + 1, mount);
        lines.insert(declaration + 1, "  maildconfig:".to_string());
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(Some(out))
}

/// Brings an already installed mail stack up to date: adds the volume that keeps
/// DKIM keys and re-creates the containers. Admin only.
pub async fn update_mailserver_stack(
    user: AuthenticatedUser,
    audit: web::Data<Arc<AuditLogger>>,
    job_manager: web::Data<Arc<crate::api::jobs::JobManager>>,
) -> impl Responder {
    const ACTION: &str = "APP_STACK_UPDATE";
    if user.require_admin().is_err() {
        audit.log_denied(
            &user,
            ACTION,
            Some("mailserver"),
            Some("Requires Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let app_dir = get_apps_dir().join("mailserver");
    let compose_file = app_dir.join("docker-compose.yml");
    let current = match fs::read_to_string(&compose_file) {
        Ok(c) => c,
        Err(_) => {
            return HttpResponse::NotFound().json(serde_json::json!({
                "error": "The mail server is not installed",
                "fix": "Install the Mailserver app first."
            }))
        }
    };
    let updated = match add_config_volume(&current) {
        Ok(None) => {
            return HttpResponse::Ok().json(serde_json::json!({ "status": "up_to_date" }));
        }
        Ok(Some(updated)) => updated,
        Err(()) => {
            return HttpResponse::Conflict().json(serde_json::json!({
                "error": "The installed mail stack was customised and cannot be updated automatically",
                "fix": "Add the volume maildconfig:/tmp/docker-mailserver to the mailserver service by hand, then restart the stack."
            }));
        }
    };

    // Replace the file in one step so a crash never leaves a half-written compose file.
    let tmp = app_dir.join("docker-compose.yml.tmp");
    if let Err(e) = fs::write(&tmp, &updated).and_then(|_| fs::rename(&tmp, &compose_file)) {
        let _ = fs::remove_file(&tmp);
        log::error!("Failed to update mailserver compose file: {}", e);
        return HttpResponse::InternalServerError().json("Failed to write compose file");
    }

    let job = job_manager
        .enqueue_job(
            "app_update",
            crate::api::jobs::JobTaskPayload::ComposeUp {
                app_id: "mailserver".to_string(),
                app_name: "Mailserver & Webmail".to_string(),
                app_dir,
            },
        )
        .await;
    match job {
        Ok(job_id) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                ACTION,
                Some("mailserver"),
                &user.client_ip,
                "ACCEPTED",
                Some(&format!(
                    "Added the DKIM config volume; enqueued job {job_id}"
                )),
            );
            HttpResponse::Accepted()
                .json(serde_json::json!({ "job_id": job_id, "status": "accepted" }))
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                ACTION,
                Some("mailserver"),
                &user.client_ip,
                "FAILED",
                Some(&e),
            );
            HttpResponse::InternalServerError().json("Failed to queue the stack update")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_templates_contains_all_apps() {
        let templates = get_app_templates();
        let ids: Vec<String> = templates.into_iter().map(|t| t.id).collect();
        assert!(ids.contains(&"nextcloud".to_string()));
        assert!(ids.contains(&"pihole".to_string()));
        assert!(ids.contains(&"wireguard".to_string()));
        assert!(ids.contains(&"vaultwarden".to_string()));
        assert!(ids.contains(&"jellyfin".to_string()));
        assert!(ids.contains(&"wordpress".to_string()));
        assert!(ids.contains(&"portainer".to_string()));
    }

    fn route(app: &str, port: u16) -> ProxyRoute {
        ProxyRoute {
            id: format!("id-{app}"),
            app_id: app.to_string(),
            domain: None,
            path_prefix: Some(format!("/apps/{app}")),
            target_url: format!("http://127.0.0.1:{port}"),
            websocket_support: true,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn test_port_allocation_skips_ports_reserved_by_proxy_routes() {
        let db = ProxyDatabase::new_in_memory().unwrap();
        db.create_or_update_route(&route("a", 18000)).unwrap();
        db.create_or_update_route(&route("b", 18001)).unwrap();
        let used = used_proxy_ports(&db);
        assert!(used.contains(&18000) && used.contains(&18001));
        let port = find_available_localhost_port_excluding(&used).unwrap();
        assert!(!used.contains(&port));
    }

    #[test]
    fn test_rollback_removes_route_and_only_fresh_dirs() {
        let db = ProxyDatabase::new_in_memory().unwrap();
        db.create_or_update_route(&route("a", 18000)).unwrap();
        let tmp = std::env::temp_dir().join(format!("wadm-rb-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        rollback_install(&db, "a", &tmp, false);
        assert!(db.get_route_by_app_id("a").unwrap().is_none());
        assert!(tmp.exists(), "pre-existing install dir must be kept");

        rollback_install(&db, "a", &tmp, true);
        assert!(!tmp.exists(), "fresh install dir must be removed");
    }

    #[test]
    fn test_is_port_available_on_ephemeral_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        assert!(!is_port_available(port));
        drop(listener);
        assert!(is_port_available(port));
    }

    #[test]
    fn test_find_available_localhost_port() {
        let port = find_available_localhost_port().expect("Failed to get available port");
        assert!(port > 0);
        assert!(is_port_available(port));
    }

    #[test]
    fn test_is_valid_app_id() {
        assert!(is_valid_app_id("nextcloud"));
        assert!(is_valid_app_id("wireguard"));
        assert!(is_valid_app_id("vaultwarden"));
        assert!(!is_valid_app_id(""));
        assert!(!is_valid_app_id("../app"));
        assert!(!is_valid_app_id("/app"));
        assert!(!is_valid_app_id(".hidden"));
        assert!(!is_valid_app_id("-flag"));
        assert!(!is_valid_app_id("app/sub"));
        assert!(!is_valid_app_id("app\\sub"));
    }

    #[test]
    fn test_zero_external_ports_policy_for_web_apps() {
        let templates = get_app_templates();
        for t in &templates {
            if t.id == "nextcloud"
                || t.id == "vaultwarden"
                || t.id == "jellyfin"
                || t.id == "wordpress"
                || t.id == "portainer"
            {
                // Zero external ports
                assert!(
                    t.ports.exposed_network_ports.is_empty(),
                    "Web app {} must have 0 exposed ports",
                    t.id
                );
                assert!(
                    t.ports.internal_web_port.is_some(),
                    "Web app {} must have internal web port",
                    t.id
                );
            }
        }
    }

    #[test]
    fn test_wireguard_requires_external_udp_port() {
        let templates = get_app_templates();
        let wg = templates
            .into_iter()
            .find(|t| t.id == "wireguard")
            .expect("WireGuard template not found");
        assert_eq!(wg.ports.exposed_network_ports.len(), 1);
        assert_eq!(wg.ports.exposed_network_ports[0].port, 51820);
        assert_eq!(wg.ports.exposed_network_ports[0].protocol, "UDP");
        assert!(wg.ports.internal_web_port.is_none());
    }

    #[test]
    fn test_sanitize_compose_domain() {
        assert_eq!(sanitize_compose_domain(None), "example.com");
        assert_eq!(sanitize_compose_domain(Some("   ")), "example.com");
        assert_eq!(
            sanitize_compose_domain(Some("Mail.My-Domain.org")),
            "mail.my-domain.org"
        );
        assert_eq!(
            sanitize_compose_domain(Some("https://mail.example.org/webmail")),
            "mail.example.org"
        );
        assert_eq!(
            sanitize_compose_domain(Some("http://sub.example.net/")),
            "sub.example.net"
        );
        assert_eq!(
            sanitize_compose_domain(Some("evil.com\n    privileged: true")),
            "example.com"
        );
        assert_eq!(
            sanitize_compose_domain(Some(".leading-dot.com")),
            "example.com"
        );
        assert_eq!(sanitize_compose_domain(Some("bad..domain")), "example.com");
        assert_eq!(
            sanitize_compose_domain(Some(&"a".repeat(254))),
            "example.com"
        );
    }

    #[test]
    fn test_route_access_info_normalizes_trailing_slash() {
        let db = ProxyDatabase::new_in_memory().unwrap();
        db.create_or_update_route(&route("vaultwarden", 18080))
            .unwrap();
        let (url, mode, port) = route_access_info(&db, "vaultwarden");
        assert_eq!(url.as_deref(), Some("/apps/vaultwarden/"));
        assert_eq!(mode.as_deref(), Some("path"));
        assert_eq!(port, Some(18080));
    }

    #[test]
    fn test_require_mail_domain() {
        assert_eq!(
            require_mail_domain(Some("Mail.Example.com")).as_deref(),
            Some("mail.example.com")
        );
        assert_eq!(
            require_mail_domain(Some("https://example.org/webmail")).as_deref(),
            Some("example.org")
        );
        for bad in [
            None,
            Some(""),
            Some("localhost"),
            Some("bad..com"),
            Some("a b.com"),
            Some("x.com\n  privileged: true"),
        ] {
            assert_eq!(require_mail_domain(bad), None, "{bad:?}");
        }
    }

    const OLD_COMPOSE: &str = "services:
  mailserver:
    volumes:
      - maildata:/var/mail
      - maillogs:/var/log/mail
      - /etc/localtime:/etc/localtime:ro
volumes:
  maildata:
  maillogs:
";

    #[test]
    fn add_config_volume_inserts_mount_and_declaration() {
        let out = add_config_volume(OLD_COMPOSE).unwrap().unwrap();
        assert!(out.contains(
            "      - maillogs:/var/log/mail\n      - maildconfig:/tmp/docker-mailserver\n"
        ));
        assert!(out.contains("\nvolumes:\n  maildconfig:\n  maildata:"));
    }

    #[test]
    fn add_config_volume_is_idempotent() {
        let once = add_config_volume(OLD_COMPOSE).unwrap().unwrap();
        assert_eq!(add_config_volume(&once), Ok(None));
    }

    #[test]
    fn add_config_volume_refuses_unknown_layouts() {
        assert_eq!(add_config_volume("services:\n  other: {}\n"), Err(()));
        assert_eq!(add_config_volume(""), Err(()));
        // Mount present but no top-level declaration to pair it with: do not guess.
        assert_eq!(
            add_config_volume("services:\n  m:\n    volumes:\n      - maillogs:/var/log/mail\n"),
            Err(())
        );
    }
}
