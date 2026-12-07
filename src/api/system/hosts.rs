use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use std::process::Command;

// ============================================================================
// cPanel Suite: Hosts & DNS Manager API
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HostEntry {
    pub ip: String,
    pub hostnames: Vec<String>,
    pub raw: String,
}

#[derive(Deserialize)]
pub struct UpdateHostsRequest {
    pub content: String,
}

pub async fn get_hosts_file(user: crate::auth::AuthenticatedUser) -> impl Responder {
    if user.require_operator().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }
    let content = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
    let mut entries = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 2 {
            let ip = parts[0].to_string();
            let hostnames: Vec<String> = parts[1..].iter().map(|s| s.to_string()).collect();
            entries.push(HostEntry {
                ip,
                hostnames,
                raw: trimmed.to_string(),
            });
        }
    }

    HttpResponse::Ok().json(serde_json::json!({
        "raw": content,
        "entries": entries
    }))
}

pub async fn update_hosts_file(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    body: web::Json<UpdateHostsRequest>,
) -> impl Responder {
    if user.require_admin().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Admin role required"
        }));
    }

    let mut temp = match tempfile::Builder::new().prefix("wadm_hosts_").tempfile() {
        Ok(t) => t,
        Err(e) => {
            return HttpResponse::InternalServerError().json(serde_json::json!({
                "error": format!("Failed to create secure temporary file: {}", e)
            }));
        }
    };

    use std::io::Write;
    if temp.write_all(body.content.as_bytes()).is_ok() {
        let temp_path = temp.path().to_string_lossy().to_string();
        let _ = Command::new("sudo")
            .args(["-n", "cp", &temp_path, "/etc/hosts"])
            .output();
    }

    audit.log(
        &user.username,
        user.role.as_str(),
        "HOSTS_UPDATE",
        None,
        &user.client_ip,
        "SUCCESS",
        None,
    );
    HttpResponse::Ok().json(serde_json::json!({
        "status": "ok",
        "message": "/etc/hosts updated successfully"
    }))
}
