#![allow(deprecated)]
use actix_web::{web, HttpResponse, Responder};
use bollard::Docker;
use futures_util::stream::TryStreamExt;
use log::info;
use serde::{Deserialize, Serialize};

use std::process::Command;

/// Path of the Docker daemon socket: `DOCKER_HOST=unix://...` when set, otherwise the
/// default `/var/run/docker.sock`.
fn docker_socket_path(docker_host: Option<&str>) -> std::path::PathBuf {
    match docker_host.and_then(|h| h.strip_prefix("unix://")) {
        Some(path) if !path.is_empty() => std::path::PathBuf::from(path),
        _ => std::path::PathBuf::from("/var/run/docker.sock"),
    }
}

/// Whether this process can talk to the Docker daemon itself (for example through a
/// mounted `/var/run/docker.sock` inside a container). Connecting is the exact access
/// check, so group membership and read-only mounts are handled correctly.
pub fn docker_daemon_reachable() -> bool {
    let host = std::env::var("DOCKER_HOST").ok();
    std::os::unix::net::UnixStream::connect(docker_socket_path(host.as_deref())).is_ok()
}

/// Builds `program args...`, wrapped in `sudo -n` unless the daemon is reachable
/// directly. Containerised deployments have no sudo policy (and often run with
/// `no-new-privileges`), but do have the daemon socket.
fn privileged_command(direct: bool, program: &str, args: &[&str]) -> Command {
    if direct {
        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd
    } else {
        let mut cmd = Command::new("sudo");
        cmd.arg("-n").arg(program).args(args);
        cmd
    }
}

/// `docker <args>` as the current user when the daemon socket is usable, else via sudo.
pub fn docker_command(args: &[&str]) -> Command {
    privileged_command(docker_daemon_reachable(), "docker", args)
}

/// Legacy standalone `docker-compose <args>` with the same privilege handling.
pub fn docker_compose_v1_command(args: &[&str]) -> Command {
    privileged_command(docker_daemon_reachable(), "docker-compose", args)
}

#[derive(Serialize)]
struct ContainerInfo {
    id: String,
    name: String,
    image: String,
    status: String,
    state: String,
}

#[derive(Serialize)]
pub struct ContainerStats {
    pub id: String,
    pub cpu_usage: f64,
    pub memory_usage: u64,
}

#[derive(Serialize)]
pub struct DockerStatus {
    pub installed: bool,
    pub running: bool,
    pub version: String,
}

#[derive(Deserialize)]
pub struct ContainerAction {
    pub action: String,
}

pub async fn list_containers() -> impl Responder {
    let docker = match Docker::connect_with_local_defaults() {
        Ok(d) => d,
        Err(_) => {
            return HttpResponse::InternalServerError().json("Failed to connect to Docker socket")
        }
    };

    let options = Some(bollard::container::ListContainersOptions::<String> {
        all: true,
        ..Default::default()
    });

    match docker.list_containers(options).await {
        Ok(containers) => {
            let info: Vec<ContainerInfo> = containers
                .into_iter()
                .map(|c| ContainerInfo {
                    id: c.id.unwrap_or_default(),
                    name: c
                        .names
                        .unwrap_or_default()
                        .first()
                        .cloned()
                        .unwrap_or_default()
                        .trim_start_matches('/')
                        .to_string(),
                    image: c.image.unwrap_or_default(),
                    status: c.status.unwrap_or_default(),
                    state: match c.state {
                        Some(s) => format!("{:?}", s).to_lowercase(),
                        None => "unknown".to_string(),
                    },
                })
                .collect();
            HttpResponse::Ok().json(info)
        }
        Err(e) => HttpResponse::InternalServerError().json(format!("Docker error: {}", e)),
    }
}

pub async fn get_container_stats(id: web::Path<String>) -> impl Responder {
    let docker = match Docker::connect_with_local_defaults() {
        Ok(d) => d,
        Err(_) => {
            return HttpResponse::InternalServerError().json("Failed to connect to Docker socket")
        }
    };

    let options = Some(bollard::container::StatsOptions {
        stream: false,
        one_shot: true,
    });

    let container_id = id.into_inner();
    match docker.stats(&container_id, options).try_next().await {
        Ok(Some(stats)) => {
            let cpu_stats = stats.cpu_stats;
            let precpu_stats = stats.precpu_stats;

            let cpu_usage_total = cpu_stats
                .as_ref()
                .and_then(|c| c.cpu_usage.as_ref())
                .and_then(|u| u.total_usage)
                .unwrap_or(0);

            let precpu_usage_total = precpu_stats
                .as_ref()
                .and_then(|c| c.cpu_usage.as_ref())
                .and_then(|u| u.total_usage)
                .unwrap_or(0);

            let system_cpu_usage = cpu_stats
                .as_ref()
                .and_then(|c| c.system_cpu_usage)
                .unwrap_or(0);

            let presystem_cpu_usage = precpu_stats
                .as_ref()
                .and_then(|c| c.system_cpu_usage)
                .unwrap_or(0);

            let online_cpus = cpu_stats.as_ref().and_then(|c| c.online_cpus).unwrap_or(1);

            let cpu_delta = cpu_usage_total as f64 - precpu_usage_total as f64;
            let system_delta = system_cpu_usage as f64 - presystem_cpu_usage as f64;

            let mut cpu_percent = 0.0;
            if system_delta > 0.0 && cpu_delta > 0.0 {
                cpu_percent = (cpu_delta / system_delta) * (online_cpus as f64) * 100.0;
            }

            let memory_usage = stats
                .memory_stats
                .as_ref()
                .and_then(|m| m.usage)
                .unwrap_or(0);

            HttpResponse::Ok().json(ContainerStats {
                id: container_id,
                cpu_usage: cpu_percent,
                memory_usage,
            })
        }
        Ok(None) => HttpResponse::NotFound().json("No stats found"),
        Err(e) => HttpResponse::InternalServerError().json(format!("Failed to fetch stats: {}", e)),
    }
}

pub async fn control_container(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    id: web::Path<String>,
    body: web::Json<ContainerAction>,
) -> impl Responder {
    let container_id = id.into_inner();
    let action = &body.action;

    let perm_check = if action == "remove" {
        user.require_admin()
    } else {
        user.require_operator()
    };

    if perm_check.is_err() {
        audit.log_denied(
            &user,
            "DOCKER_ACTION",
            Some(&container_id),
            Some(&format!("Action '{}' requires higher privileges", action)),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let docker = match Docker::connect_with_local_defaults() {
        Ok(d) => d,
        Err(_) => {
            return HttpResponse::InternalServerError().json("Failed to connect to Docker socket")
        }
    };

    info!(
        "Initiating Docker action: {} on container {}",
        action, container_id
    );
    let result = match action.as_str() {
        "start" => {
            docker
                .start_container(
                    &container_id,
                    None::<bollard::container::StartContainerOptions<String>>,
                )
                .await
        }
        "stop" => {
            docker
                .stop_container(
                    &container_id,
                    None::<bollard::container::StopContainerOptions>,
                )
                .await
        }
        "restart" => {
            docker
                .restart_container(
                    &container_id,
                    None::<bollard::container::RestartContainerOptions>,
                )
                .await
        }
        "remove" => {
            docker
                .remove_container(
                    &container_id,
                    None::<bollard::container::RemoveContainerOptions>,
                )
                .await
        }
        _ => return HttpResponse::BadRequest().json("Invalid action"),
    };

    match result {
        Ok(_) => {
            info!("Successfully {}ed container {}", action, container_id);
            audit.log(
                &user.username,
                user.role.as_str(),
                "DOCKER_ACTION",
                Some(&container_id),
                &user.client_ip,
                "SUCCESS",
                Some(&format!("Action: {}", action)),
            );
            HttpResponse::Ok().json(format!("Container {} {}ed", container_id, action))
        }
        Err(e) => {
            info!(
                "Docker action {} failed for {}: {}",
                action, container_id, e
            );
            audit.log(
                &user.username,
                user.role.as_str(),
                "DOCKER_ACTION",
                Some(&container_id),
                &user.client_ip,
                "FAILED",
                Some(&e.to_string()),
            );
            HttpResponse::InternalServerError().json(format!("Docker action failed: {}", e))
        }
    }
}

pub async fn get_status() -> impl Responder {
    let installed = Command::new("which")
        .arg("docker")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    // A reachable daemon socket means Docker is running even where there is no systemd
    // (containers); otherwise ask systemd.
    let mut running = installed && docker_daemon_reachable();
    if installed && !running {
        if let Ok(output) = Command::new("sudo")
            .args(["-n", "systemctl", "is-active", "docker"])
            .output()
        {
            let s = String::from_utf8_lossy(&output.stdout);
            if s.trim() == "active" {
                running = true;
            }
        }
    }

    let mut version = String::new();
    if installed {
        if let Ok(output) = Command::new("docker").arg("--version").output() {
            version = String::from_utf8_lossy(&output.stdout).trim().to_string();
        }
    }

    HttpResponse::Ok().json(DockerStatus {
        installed,
        running,
        version,
    })
}

pub async fn start_service(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
) -> impl Responder {
    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "DOCKER_SERVICE_START",
            Some("docker.service"),
            Some("Requires Operator or Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let status = Command::new("sudo")
        .args(["-n", "systemctl", "start", "docker"])
        .status();

    match status {
        Ok(s) => {
            if s.success() {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "DOCKER_SERVICE_START",
                    Some("docker.service"),
                    &user.client_ip,
                    "SUCCESS",
                    None,
                );
                HttpResponse::Ok().json("Docker service started")
            } else {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "DOCKER_SERVICE_START",
                    Some("docker.service"),
                    &user.client_ip,
                    "FAILED",
                    Some("systemctl start docker exited with error"),
                );
                HttpResponse::InternalServerError().json("Failed to start docker service")
            }
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "DOCKER_SERVICE_START",
                Some("docker.service"),
                &user.client_ip,
                "FAILED",
                Some(&e.to_string()),
            );
            HttpResponse::InternalServerError().json(format!("Error: {}", e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_docker_socket_path_resolution() {
        assert_eq!(
            docker_socket_path(None),
            std::path::PathBuf::from("/var/run/docker.sock")
        );
        assert_eq!(
            docker_socket_path(Some("unix:///run/user/1000/docker.sock")),
            std::path::PathBuf::from("/run/user/1000/docker.sock")
        );
        assert_eq!(
            docker_socket_path(Some("tcp://10.0.0.5:2375")),
            std::path::PathBuf::from("/var/run/docker.sock")
        );
    }

    #[test]
    fn test_privileged_command_only_uses_sudo_when_the_socket_is_unreachable() {
        let direct = privileged_command(true, "docker", &["compose", "up", "-d"]);
        assert_eq!(direct.get_program(), "docker");
        assert_eq!(
            direct.get_args().collect::<Vec<_>>(),
            ["compose", "up", "-d"]
        );

        let wrapped = privileged_command(false, "docker", &["compose", "up", "-d"]);
        assert_eq!(wrapped.get_program(), "sudo");
        assert_eq!(
            wrapped.get_args().collect::<Vec<_>>(),
            ["-n", "docker", "compose", "up", "-d"]
        );
    }
}
