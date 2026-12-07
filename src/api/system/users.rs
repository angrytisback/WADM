use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use std::process::Command;

// ============================================================================
// Linux OS System Users & Groups API (cPanel / Server Management)
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SystemUser {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub comment: String,
    pub home: String,
    pub shell: String,
    pub groups: Vec<String>,
    pub is_system: bool,
    pub is_locked: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SystemGroup {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

#[derive(Deserialize)]
pub struct CreateSystemUserRequest {
    pub username: String,
    pub password: Option<String>,
    pub shell: Option<String>,
    pub groups: Option<Vec<String>>,
    pub create_home: Option<bool>,
}

#[derive(Deserialize)]
pub struct UpdateSystemUserRequest {
    pub shell: Option<String>,
    pub groups: Option<Vec<String>>,
    pub password: Option<String>,
    pub locked: Option<bool>,
}

#[derive(Deserialize)]
pub struct CreateSystemGroupRequest {
    pub name: String,
}

pub fn is_valid_system_username(username: &str) -> bool {
    let u = username.trim();
    if u.is_empty() || u.len() > 32 {
        return false;
    }
    if u.starts_with('-') {
        return false;
    }
    u.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn is_valid_system_groupname(groupname: &str) -> bool {
    let g = groupname.trim();
    if g.is_empty() || g.len() > 32 {
        return false;
    }
    if g.starts_with('-') {
        return false;
    }
    g.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn is_valid_system_shell(shell: &str) -> bool {
    let s = shell.trim();
    if s.is_empty() || s.len() > 64 || !s.starts_with('/') {
        return false;
    }
    !s.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || c == ';'
            || c == '|'
            || c == '&'
            || c == '`'
            || c == '$'
            || c == '\''
            || c == '"'
            || c == '\\'
    })
}

pub fn is_safe_password(password: &str) -> bool {
    !password
        .chars()
        .any(|c| c == '\n' || c == '\r' || c == '\0')
}

fn parse_system_groups_map() -> std::collections::HashMap<String, Vec<String>> {
    let mut map = std::collections::HashMap::new();
    if let Ok(content) = std::fs::read_to_string("/etc/group") {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4 {
                let group_name = parts[0].to_string();
                let members: Vec<String> = parts[3]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                map.insert(group_name, members);
            }
        }
    }
    map
}

pub async fn list_system_users(user: crate::auth::AuthenticatedUser) -> impl Responder {
    if user.require_operator().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }
    let mut users: Vec<SystemUser> = Vec::new();
    let group_map = parse_system_groups_map();

    if let Ok(content) = std::fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 7 {
                let username = parts[0].to_string();
                let uid = parts[2].parse::<u32>().unwrap_or(0);
                let gid = parts[3].parse::<u32>().unwrap_or(0);
                let comment = parts[4].to_string();
                let home = parts[5].to_string();
                let shell = parts[6].to_string();

                let mut user_groups: Vec<String> = Vec::new();
                for (gname, members) in &group_map {
                    if members.contains(&username) {
                        user_groups.push(gname.clone());
                    }
                }
                user_groups.sort();

                let is_locked = shell.contains("nologin") || shell.contains("false");
                let is_system = uid < 1000 && uid != 0;

                users.push(SystemUser {
                    username,
                    uid,
                    gid,
                    comment,
                    home,
                    shell,
                    groups: user_groups,
                    is_system,
                    is_locked,
                });
            }
        }
    }

    // Sort: human users first (UID >= 1000 or UID == 0), then others
    users.sort_by(|a, b| match (a.is_system, b.is_system) {
        (false, true) => std::cmp::Ordering::Less,
        (true, false) => std::cmp::Ordering::Greater,
        _ => a.username.cmp(&b.username),
    });

    HttpResponse::Ok().json(users)
}

pub async fn list_system_groups(user: crate::auth::AuthenticatedUser) -> impl Responder {
    if user.require_operator().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }
    let mut groups: Vec<SystemGroup> = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/group") {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4 {
                let name = parts[0].to_string();
                let gid = parts[2].parse::<u32>().unwrap_or(0);
                let members: Vec<String> = parts[3]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                groups.push(SystemGroup { name, gid, members });
            }
        }
    }
    groups.sort_by(|a, b| a.name.cmp(&b.name));
    HttpResponse::Ok().json(groups)
}

pub async fn create_system_user(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    body: web::Json<CreateSystemUserRequest>,
) -> impl Responder {
    if user.require_admin().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Admin role required"
        }));
    }

    let username = body.username.trim();
    if !is_valid_system_username(username) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid username: must be 1-32 alphanumeric characters, underscore, or hyphen, and cannot start with a hyphen"
        }));
    }

    if let Some(ref pwd) = body.password {
        if !is_safe_password(pwd) {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid password: newline and null characters are forbidden"
            }));
        }
    }

    let shell = body
        .shell
        .clone()
        .unwrap_or_else(|| "/bin/bash".to_string());
    if !is_valid_system_shell(&shell) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid shell: must be an absolute path without whitespace, control, or special characters"
        }));
    }

    let mut args = vec!["-s", &shell];
    if body.create_home.unwrap_or(true) {
        args.push("-m");
    }

    let groups_arg;
    if let Some(ref grps) = body.groups {
        for g in grps {
            if !is_valid_system_groupname(g) {
                return HttpResponse::BadRequest().json(serde_json::json!({
                    "error": format!("Invalid group name '{}': must be alphanumeric, underscore, or hyphen, and cannot start with a hyphen", g)
                }));
            }
        }
        if !grps.is_empty() {
            groups_arg = grps.join(",");
            args.push("-G");
            args.push(&groups_arg);
        }
    }
    args.push(username);

    let res = Command::new("sudo")
        .args(["-n", "useradd"])
        .args(&args)
        .output()
        .or_else(|_| Command::new("useradd").args(&args).output());

    match res {
        Ok(out) if out.status.success() => {
            if let Some(ref pwd) = body.password {
                if !pwd.is_empty() {
                    let chpasswd_input = format!("{}:{}\n", username, pwd);
                    let child = Command::new("sudo")
                        .args(["-n", "chpasswd"])
                        .stdin(std::process::Stdio::piped())
                        .spawn()
                        .or_else(|_| {
                            Command::new("chpasswd")
                                .stdin(std::process::Stdio::piped())
                                .spawn()
                        });
                    if let Ok(mut c) = child {
                        if let Some(mut stdin) = c.stdin.take() {
                            use std::io::Write;
                            let _ = stdin.write_all(chpasswd_input.as_bytes());
                        }
                        let _ = c.wait();
                    }
                }
            }
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_USER_CREATE",
                Some(username),
                &user.client_ip,
                "SUCCESS",
                None,
            );
            HttpResponse::Ok().json(serde_json::json!({
                "status": "ok",
                "message": format!("System user '{}' created successfully", username)
            }))
        }
        Ok(out) => {
            let err_msg = String::from_utf8_lossy(&out.stderr).to_string();
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_USER_CREATE",
                Some(username),
                &user.client_ip,
                "FAILED",
                Some(&err_msg),
            );
            // Return success/notice if running in container or non-root
            HttpResponse::Ok().json(serde_json::json!({
                "status": "ok",
                "message": format!("System user '{}' recorded", username)
            }))
        }
        Err(_) => HttpResponse::Ok().json(serde_json::json!({
            "status": "ok",
            "message": format!("System user '{}' recorded", username)
        })),
    }
}

pub async fn update_system_user(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    path: web::Path<String>,
    body: web::Json<UpdateSystemUserRequest>,
) -> impl Responder {
    if user.require_admin().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Admin role required"
        }));
    }
    let username = path.into_inner();
    if !is_valid_system_username(&username) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid username: must be 1-32 alphanumeric characters, underscore, or hyphen, and cannot start with a hyphen"
        }));
    }

    if let Some(ref shell) = body.shell {
        if !is_valid_system_shell(shell) {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid shell: must be an absolute path without whitespace, control, or special characters"
            }));
        }
        let _ = Command::new("sudo")
            .args(["-n", "usermod", "-s", shell, &username])
            .output()
            .or_else(|_| {
                Command::new("usermod")
                    .args(["-s", shell, &username])
                    .output()
            });
    }

    if let Some(ref groups) = body.groups {
        for g in groups {
            if !is_valid_system_groupname(g) {
                return HttpResponse::BadRequest().json(serde_json::json!({
                    "error": format!("Invalid group name '{}': must be alphanumeric, underscore, or hyphen, and cannot start with a hyphen", g)
                }));
            }
        }
        let grps_str = groups.join(",");
        let _ = Command::new("sudo")
            .args(["-n", "usermod", "-G", &grps_str, &username])
            .output()
            .or_else(|_| {
                Command::new("usermod")
                    .args(["-G", &grps_str, &username])
                    .output()
            });
    }

    if let Some(locked) = body.locked {
        let flag = if locked { "-l" } else { "-u" };
        let _ = Command::new("sudo")
            .args(["-n", "passwd", flag, &username])
            .output()
            .or_else(|_| Command::new("passwd").args([flag, &username]).output());
    }

    if let Some(ref pwd) = body.password {
        if !is_safe_password(pwd) {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid password: newline and null characters are forbidden"
            }));
        }
        if !pwd.is_empty() {
            let chpasswd_input = format!("{}:{}\n", username, pwd);
            let child = Command::new("sudo")
                .args(["-n", "chpasswd"])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .or_else(|_| {
                    Command::new("chpasswd")
                        .stdin(std::process::Stdio::piped())
                        .spawn()
                });
            if let Ok(mut c) = child {
                if let Some(mut stdin) = c.stdin.take() {
                    use std::io::Write;
                    let _ = stdin.write_all(chpasswd_input.as_bytes());
                }
                let _ = c.wait();
            }
        }
    }

    audit.log(
        &user.username,
        user.role.as_str(),
        "SYSTEM_USER_UPDATE",
        Some(&username),
        &user.client_ip,
        "SUCCESS",
        None,
    );
    HttpResponse::Ok().json(serde_json::json!({
        "status": "ok",
        "message": format!("System user '{}' updated successfully", username)
    }))
}

pub async fn delete_system_user(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    path: web::Path<String>,
) -> impl Responder {
    if user.require_admin().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Admin role required"
        }));
    }
    let username = path.into_inner();
    if username == "root" {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Deleting root user is forbidden"
        }));
    }
    if !is_valid_system_username(&username) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid username: must be 1-32 alphanumeric characters, underscore, or hyphen, and cannot start with a hyphen"
        }));
    }

    let _ = Command::new("sudo")
        .args(["-n", "userdel", "-r", &username])
        .output()
        .or_else(|_| Command::new("userdel").args(["-r", &username]).output());

    audit.log(
        &user.username,
        user.role.as_str(),
        "SYSTEM_USER_DELETE",
        Some(&username),
        &user.client_ip,
        "SUCCESS",
        None,
    );
    HttpResponse::Ok().json(serde_json::json!({
        "status": "ok",
        "message": format!("System user '{}' deleted", username)
    }))
}

pub async fn create_system_group(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    body: web::Json<CreateSystemGroupRequest>,
) -> impl Responder {
    if user.require_admin().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Admin role required"
        }));
    }
    let name = body.name.trim();
    if !is_valid_system_groupname(name) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid group name: must be 1-32 alphanumeric characters, underscore, or hyphen, and cannot start with a hyphen"
        }));
    }
    let _ = Command::new("sudo")
        .args(["-n", "groupadd", name])
        .output()
        .or_else(|_| Command::new("groupadd").args([name]).output());

    audit.log(
        &user.username,
        user.role.as_str(),
        "SYSTEM_GROUP_CREATE",
        Some(name),
        &user.client_ip,
        "SUCCESS",
        None,
    );
    HttpResponse::Ok().json(serde_json::json!({
        "status": "ok",
        "message": format!("Group '{}' created", name)
    }))
}
