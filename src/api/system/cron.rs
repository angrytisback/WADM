use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use std::process::Command;

pub fn is_safe_cron_field(field: &str) -> bool {
    if field.trim().is_empty() {
        return false;
    }
    !field.chars().any(|c| c == '\n' || c == '\r' || c == '\0')
}

// ============================================================================
// cPanel Suite: Cron Jobs API
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CronJob {
    pub id: String,
    pub schedule: String,
    pub command: String,
    pub user: String,
    pub active: bool,
}

#[derive(Deserialize)]
pub struct AddCronJobRequest {
    pub schedule: String,
    pub command: String,
    #[allow(dead_code)]
    pub user: Option<String>,
}

#[derive(Deserialize)]
pub struct DeleteCronJobRequest {
    pub id: String,
}

/// Read the current user's crontab. "no crontab for <user>" is an empty crontab; every other
/// failure is an error so callers never overwrite a crontab they could not read.
fn read_crontab() -> Result<String, String> {
    let out = Command::new("crontab")
        .arg("-l")
        .output()
        .map_err(|e| format!("crontab is not available: {}", e))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).to_string());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if stderr.to_lowercase().contains("no crontab") {
        Ok(String::new())
    } else {
        Err(format!("Failed to read crontab: {}", stderr.trim()))
    }
}

/// Install `content` as the current user's crontab, checking the exit status.
fn write_crontab(content: &str) -> Result<(), String> {
    use std::io::Write;
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("crontab is not available: {}", e))?;
    let write_res = child
        .stdin
        .take()
        .ok_or_else(|| "Failed to open crontab stdin".to_string())
        .and_then(|mut stdin| {
            stdin
                .write_all(content.as_bytes())
                .map_err(|e| format!("Failed to write crontab: {}", e))
        });
    let out = child
        .wait_with_output()
        .map_err(|e| format!("Failed to run crontab: {}", e))?;
    write_res?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "crontab rejected the new table: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Accept `@reboot`-style macros or exactly five classic cron fields.
pub fn is_valid_cron_schedule(schedule: &str) -> bool {
    const MACROS: [&str; 8] = [
        "@reboot",
        "@yearly",
        "@annually",
        "@monthly",
        "@weekly",
        "@daily",
        "@midnight",
        "@hourly",
    ];
    let mut iter = schedule.split_whitespace();
    let Some(first) = iter.next() else {
        return false;
    };
    let Some(second) = iter.next() else {
        return MACROS.contains(&first);
    };
    let (Some(third), Some(fourth), Some(fifth), None) =
        (iter.next(), iter.next(), iter.next(), iter.next())
    else {
        return false;
    };
    is_valid_cron_field(first)
        && is_valid_cron_field(second)
        && is_valid_cron_field(third)
        && is_valid_cron_field(fourth)
        && is_valid_cron_field(fifth)
}

fn is_valid_cron_field(field: &str) -> bool {
    const NAMES: [&str; 19] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec", "sun",
        "mon", "tue", "wed", "thu", "fri", "sat",
    ];
    !field.is_empty()
        && field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'*' | b'/' | b',' | b'-' | b'?'))
        && field
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|t| !t.is_empty())
            .all(|t| NAMES.iter().any(|n| t.eq_ignore_ascii_case(n)))
}

/// Split a crontab line into (schedule, command) if it is a job entry (not env/blank).
pub(super) fn parse_cron_entry(line: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.first().is_some_and(|p| p.starts_with('@')) {
        if parts.len() >= 2 && is_valid_cron_schedule(parts[0]) {
            return Some((parts[0].to_string(), parts[1..].join(" ")));
        }
        return None;
    }
    if parts.len() >= 6 && is_valid_cron_schedule(&parts[0..5].join(" ")) {
        return Some((parts[0..5].join(" "), parts[5..].join(" ")));
    }
    None
}

pub async fn list_cron_jobs(user: crate::auth::AuthenticatedUser) -> impl Responder {
    if user.require_operator().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let content = match tokio::task::spawn_blocking(read_crontab).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return HttpResponse::InternalServerError().json(serde_json::json!({ "error": e }))
        }
        Err(e) => {
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({ "error": e.to_string() }))
        }
    };

    let mut jobs: Vec<CronJob> = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_comment = trimmed.starts_with('#');
        let effective_line = if is_comment {
            trimmed.trim_start_matches('#').trim()
        } else {
            trimmed
        };
        if let Some((schedule, command)) = parse_cron_entry(effective_line) {
            jobs.push(CronJob {
                id: format!("user-{}", idx),
                schedule,
                command,
                user: "current".to_string(),
                active: !is_comment,
            });
        }
    }

    HttpResponse::Ok().json(jobs)
}

pub async fn add_cron_job(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    body: web::Json<AddCronJobRequest>,
) -> impl Responder {
    if user.require_admin().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Admin role required"
        }));
    }

    if !is_safe_cron_field(&body.schedule) || !is_safe_cron_field(&body.command) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid cron job: schedule and command cannot contain newline or null characters and cannot be empty"
        }));
    }
    if !is_valid_cron_schedule(&body.schedule) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid schedule: use five cron fields (e.g. \"0 2 * * *\") or a macro such as @reboot or @daily"
        }));
    }

    let schedule = body
        .schedule
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let cron_line = format!("{} {}\n", schedule, body.command.trim());
    let result = tokio::task::spawn_blocking(move || {
        let mut current = read_crontab()?;
        if !current.is_empty() && !current.ends_with('\n') {
            current.push('\n');
        }
        current.push_str(&cron_line);
        write_crontab(&current)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);

    match result {
        Ok(()) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "CRON_ADD",
                Some(&body.command),
                &user.client_ip,
                "SUCCESS",
                None,
            );
            HttpResponse::Ok().json(serde_json::json!({
                "status": "ok",
                "message": "Cron job added successfully"
            }))
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "CRON_ADD",
                Some(&body.command),
                &user.client_ip,
                "FAILED",
                Some(&e),
            );
            HttpResponse::InternalServerError().json(serde_json::json!({ "error": e }))
        }
    }
}

pub async fn delete_cron_job(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    body: web::Json<DeleteCronJobRequest>,
) -> impl Responder {
    if user.require_admin().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Admin role required"
        }));
    }

    let Some(idx) = body
        .id
        .strip_prefix("user-")
        .and_then(|n| n.parse::<usize>().ok())
    else {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid cron job id"
        }));
    };

    // Ok(Some(())) = removed, Ok(None) = no such job (the table changed since it was listed)
    let id = body.id.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Option<()>, String> {
        let current = read_crontab()?;
        let lines: Vec<&str> = current.lines().collect();
        let is_job = |l: &str| {
            let t = l.trim();
            let eff = if t.starts_with('#') {
                t.trim_start_matches('#').trim()
            } else {
                t
            };
            parse_cron_entry(eff).is_some()
        };
        match lines.get(idx) {
            Some(l) if is_job(l) => {}
            _ => return Ok(None),
        }
        let mut kept = String::new();
        for (i, l) in lines.iter().enumerate() {
            if i != idx {
                kept.push_str(l);
                kept.push('\n');
            }
        }
        write_crontab(&kept).map(|_| Some(()))
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);

    match result {
        Ok(Some(())) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "CRON_DELETE",
                Some(&id),
                &user.client_ip,
                "SUCCESS",
                None,
            );
            HttpResponse::Ok().json(serde_json::json!({
                "status": "ok",
                "message": "Cron job removed"
            }))
        }
        Ok(None) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "CRON_DELETE",
                Some(&id),
                &user.client_ip,
                "FAILED",
                Some("Cron job not found (crontab changed since listing)"),
            );
            HttpResponse::NotFound().json(serde_json::json!({
                "error": "Cron job not found; refresh the list and try again"
            }))
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "CRON_DELETE",
                Some(&id),
                &user.client_ip,
                "FAILED",
                Some(&e),
            );
            HttpResponse::InternalServerError().json(serde_json::json!({ "error": e }))
        }
    }
}
