use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct Service {
    name: String,
    status: String,
    description: String,
}

#[derive(Deserialize)]
pub struct ServiceControl {
    action: String,
}

pub async fn list_services() -> impl Responder {
    use std::collections::HashSet;

    let mut services = Vec::new();
    let mut seen_names = HashSet::new();

    if let Ok(output) = crate::drivers::cmd::run_read_only_std(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--all",
            "--no-pager",
            "--no-legend",
            "--plain",
            "--full",
        ],
    ) {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines().filter(|l| !l.is_empty()) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let name = parts[0].to_string();
                if name.starts_with("dbus-") || name.starts_with("user@") {
                    continue;
                }

                seen_names.insert(name.clone());

                let raw_status = parts[3].to_string();
                let nice_status = match raw_status.as_str() {
                    "running" => "Active (Running)",
                    "exited" => "Active (Exited)",
                    "dead" => "Stopped",
                    "failed" => "Failed",
                    _ => &raw_status,
                };

                services.push(Service {
                    name,
                    status: nice_status.to_string(),
                    description: parts[4..].join(" "),
                });
            }
        }
    }

    if let Ok(output) = crate::drivers::cmd::run_read_only_std(
        "systemctl",
        &[
            "list-unit-files",
            "--type=service",
            "--no-pager",
            "--no-legend",
            "--plain",
        ],
    ) {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines().filter(|l| !l.is_empty()) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();

                if seen_names.contains(&name)
                    || name.starts_with("dbus-")
                    || name.starts_with("user@")
                {
                    continue;
                }

                services.push(Service {
                    name,
                    status: "Stopped".to_string(),
                    description: "Available (Not Loaded)".to_string(),
                });
            }
        }
    }

    // OpenRC fallback (e.g. Alpine Linux) when systemd returns nothing
    if services.is_empty() && crate::drivers::cmd::command_exists("rc-status") {
        if let Ok(output) = crate::drivers::cmd::run_read_only_std("rc-status", &["--all"]) {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.ends_with(':') {
                    continue;
                }
                if let Some((name_part, status_part)) = trimmed.split_once('[') {
                    let name = name_part.trim().to_string();
                    if !name.is_empty() && seen_names.insert(name.clone()) {
                        let raw_state = status_part.trim_end_matches(']').trim();
                        let nice_status = match raw_state {
                            "started" => "Active (Running)",
                            "stopped" => "Stopped",
                            "crashed" => "Failed",
                            _ => raw_state,
                        };
                        services.push(Service {
                            name,
                            status: nice_status.to_string(),
                            description: "OpenRC service".to_string(),
                        });
                    }
                }
            }
        }
    }

    services.sort_by(|a, b| a.name.cmp(&b.name));

    HttpResponse::Ok().json(services)
}

fn is_valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '@')
}

fn action_past_tense(action: &str) -> &'static str {
    match action {
        "start" => "started",
        "stop" => "stopped",
        "restart" => "restarted",
        "enable" => "enabled",
        "disable" => "disabled",
        _ => "updated",
    }
}

pub async fn control_service(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    path: web::Path<String>,
    body: web::Json<ServiceControl>,
) -> impl Responder {
    let service_name = path.into_inner();
    let action = &body.action;

    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "SERVICE_ACTION",
            Some(&service_name),
            Some("Requires Operator or Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    if !is_valid_service_name(&service_name) {
        return HttpResponse::BadRequest().json("Invalid service name");
    }

    if !["start", "stop", "restart", "enable", "disable"].contains(&action.as_str()) {
        return HttpResponse::BadRequest().json("Invalid action");
    }

    let output = if crate::drivers::cmd::command_exists("systemctl")
        || !crate::drivers::cmd::command_exists("rc-service")
    {
        crate::drivers::cmd::privileged_std("systemctl", &[action, &service_name]).output()
    } else {
        crate::drivers::cmd::privileged_std("rc-service", &[&service_name, action]).output()
    };

    match output {
        Ok(out) if out.status.success() => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SERVICE_ACTION",
                Some(&service_name),
                &user.client_ip,
                "SUCCESS",
                Some(&format!("Action: {}", action)),
            );
            HttpResponse::Ok().json(format!(
                "Service {} {}",
                service_name,
                action_past_tense(action)
            ))
        }
        Ok(out) => {
            let err_msg = String::from_utf8_lossy(&out.stderr).to_string();
            audit.log(
                &user.username,
                user.role.as_str(),
                "SERVICE_ACTION",
                Some(&service_name),
                &user.client_ip,
                "FAILED",
                Some(&err_msg),
            );
            HttpResponse::InternalServerError().body(err_msg)
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SERVICE_ACTION",
                Some(&service_name),
                &user.client_ip,
                "FAILED",
                Some(&e.to_string()),
            );
            HttpResponse::InternalServerError().json("Failed to execute command")
        }
    }
}

pub async fn get_service_logs(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    path: web::Path<String>,
) -> impl Responder {
    let service_name = path.into_inner();

    // Service journals routinely contain tokens, IPs and stack traces.
    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "SERVICE_LOGS",
            Some(&service_name),
            Some("Requires Operator or Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    if !is_valid_service_name(&service_name) {
        return HttpResponse::BadRequest().json("Invalid service name");
    }

    let output = crate::drivers::cmd::run_read_only_std(
        "journalctl",
        &["-u", &service_name, "-n", "100", "--no-pager"],
    );

    match output {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.trim().is_empty() && !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let msg = if stderr.is_empty() {
                    "No service log entries returned (insufficient permissions or empty journal)."
                        .to_string()
                } else {
                    stderr
                };
                return HttpResponse::Ok().json(msg);
            }
            HttpResponse::Ok().json(stdout.to_string())
        }
        Err(_) => HttpResponse::InternalServerError().json("Failed to fetch logs"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_service_names() {
        assert!(is_valid_service_name("docker.service"));
        assert!(is_valid_service_name("nginx"));
        assert!(is_valid_service_name("user@1000.service"));
        assert!(is_valid_service_name("systemd-resolved.service"));
    }

    #[test]
    fn test_invalid_service_names_injection() {
        assert!(!is_valid_service_name(""));
        assert!(!is_valid_service_name("-oAPT"));
        assert!(!is_valid_service_name("--now"));
        assert!(!is_valid_service_name("docker.service; rm -rf /"));
        assert!(!is_valid_service_name("docker $(whoami)"));
        assert!(!is_valid_service_name("service name"));
    }

    #[test]
    fn test_action_past_tense() {
        assert_eq!(action_past_tense("start"), "started");
        assert_eq!(action_past_tense("stop"), "stopped");
        assert_eq!(action_past_tense("restart"), "restarted");
        assert_eq!(action_past_tense("enable"), "enabled");
        assert_eq!(action_past_tense("disable"), "disabled");
    }
}
