use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Deserialize)]
pub struct PowerAction {
    pub action: String, // "reboot", "shutdown", "schedule", "schedule_shutdown", "schedule_reboot", "cancel"
    pub minutes: Option<u32>,
    pub hours: Option<u32>,
}

#[derive(Serialize)]
pub struct PowerStatusResponse {
    pub scheduled: bool,
    pub mode: Option<String>,
    pub scheduled_time_usec: Option<u64>,
    pub raw: Option<String>,
}

#[derive(Deserialize)]
pub struct MaintenanceAction {
    pub action: String, // "cache_clean", "trim", "memory_flush", "swap_flush", "full_clean"
}

#[derive(Serialize)]
pub struct MaintenanceResult {
    pub success: bool,
    pub action: String,
    pub message: String,
    pub details: String,
    pub freed_mb: Option<f64>,
}

pub async fn reboot_system(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
) -> impl Responder {
    if user.require_admin().is_err() {
        audit.log_denied(&user, "SYSTEM_REBOOT", None, Some("Requires Admin role"));
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    audit.log(
        &user.username,
        user.role.as_str(),
        "SYSTEM_REBOOT",
        None,
        &user.client_ip,
        "SUCCESS",
        Some("Server reboot initiated"),
    );

    actix_web::rt::spawn(async {
        tokio::time::sleep(tokio::time::Duration::from_millis(800)).await;
        let _ = crate::drivers::cmd::privileged_std("shutdown", &["-r", "now"]).output();
        let _ = crate::drivers::cmd::privileged_std("reboot", &[]).output();
    });
    HttpResponse::Ok().json("Reboot initiated. Server is restarting now.")
}

pub fn get_scheduled_power_status() -> PowerStatusResponse {
    let path = std::path::Path::new("/run/systemd/shutdown/scheduled");
    if path.exists() {
        if let Ok(content) = std::fs::read_to_string(path) {
            let mut mode = None;
            let mut usec = None;
            for line in content.lines() {
                if let Some(m) = line.strip_prefix("MODE=") {
                    mode = Some(m.trim().to_string());
                } else if let Some(u) = line.strip_prefix("USEC=") {
                    usec = u.trim().parse::<u64>().ok();
                }
            }
            return PowerStatusResponse {
                scheduled: true,
                mode,
                scheduled_time_usec: usec,
                raw: Some(content),
            };
        }
    }
    PowerStatusResponse {
        scheduled: false,
        mode: None,
        scheduled_time_usec: None,
        raw: None,
    }
}

pub async fn get_power_status() -> impl Responder {
    HttpResponse::Ok().json(get_scheduled_power_status())
}

pub async fn handle_power_action(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    payload: web::Json<PowerAction>,
) -> impl Responder {
    if user.require_admin().is_err() {
        audit.log_denied(
            &user,
            "SYSTEM_POWER",
            Some(&payload.action),
            Some("Requires Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let total_minutes = payload.hours.unwrap_or(0) * 60 + payload.minutes.unwrap_or(0);

    match payload.action.as_str() {
        "reboot" => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_POWER",
                Some("reboot"),
                &user.client_ip,
                "SUCCESS",
                Some("Reboot initiated"),
            );
            actix_web::rt::spawn(async {
                tokio::time::sleep(tokio::time::Duration::from_millis(800)).await;
                let _ = crate::drivers::cmd::privileged_std("shutdown", &["-r", "now"]).output();
                let _ = crate::drivers::cmd::privileged_std("reboot", &[]).output();
            });
            HttpResponse::Ok().json("Reboot initiated. Server is restarting now.")
        }
        "shutdown" => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_POWER",
                Some("shutdown"),
                &user.client_ip,
                "SUCCESS",
                Some("Shutdown initiated"),
            );
            actix_web::rt::spawn(async {
                tokio::time::sleep(tokio::time::Duration::from_millis(800)).await;
                let _ = crate::drivers::cmd::privileged_std("shutdown", &["-h", "now"]).output();
            });
            HttpResponse::Ok().json("Shutdown initiated. Server is powering down now.")
        }
        "schedule" | "schedule_shutdown" => {
            let mins = if total_minutes > 0 { total_minutes } else { 60 };
            let time_arg = format!("+{}", mins);
            let output =
                crate::drivers::cmd::privileged_std("shutdown", &["-h", &time_arg]).output();
            match output {
                Ok(o) if o.status.success() => {
                    audit.log(
                        &user.username,
                        user.role.as_str(),
                        "SYSTEM_POWER",
                        Some("schedule_shutdown"),
                        &user.client_ip,
                        "SUCCESS",
                        Some(&format!("Shutdown scheduled in {} mins", mins)),
                    );
                    HttpResponse::Ok().json(format!("Shutdown scheduled in {} minutes.", mins))
                }
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr).to_string();
                    audit.log(
                        &user.username,
                        user.role.as_str(),
                        "SYSTEM_POWER",
                        Some("schedule_shutdown"),
                        &user.client_ip,
                        "FAILED",
                        Some(&err),
                    );
                    HttpResponse::InternalServerError().json(err)
                }
                Err(e) => HttpResponse::InternalServerError().json(e.to_string()),
            }
        }
        "schedule_reboot" => {
            let mins = if total_minutes > 0 { total_minutes } else { 60 };
            let time_arg = format!("+{}", mins);
            let output =
                crate::drivers::cmd::privileged_std("shutdown", &["-r", &time_arg]).output();
            match output {
                Ok(o) if o.status.success() => {
                    audit.log(
                        &user.username,
                        user.role.as_str(),
                        "SYSTEM_POWER",
                        Some("schedule_reboot"),
                        &user.client_ip,
                        "SUCCESS",
                        Some(&format!("Reboot scheduled in {} mins", mins)),
                    );
                    HttpResponse::Ok().json(format!("Reboot scheduled in {} minutes.", mins))
                }
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr).to_string();
                    audit.log(
                        &user.username,
                        user.role.as_str(),
                        "SYSTEM_POWER",
                        Some("schedule_reboot"),
                        &user.client_ip,
                        "FAILED",
                        Some(&err),
                    );
                    HttpResponse::InternalServerError().json(err)
                }
                Err(e) => HttpResponse::InternalServerError().json(e.to_string()),
            }
        }
        "cancel" => {
            let output = crate::drivers::cmd::privileged_std("shutdown", &["-c"]).output();
            match output {
                Ok(o) if o.status.success() => {
                    audit.log(
                        &user.username,
                        user.role.as_str(),
                        "SYSTEM_POWER",
                        Some("cancel"),
                        &user.client_ip,
                        "SUCCESS",
                        Some("Scheduled shutdown/reboot cancelled"),
                    );
                    HttpResponse::Ok().json("Scheduled power sequence successfully cancelled.")
                }
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr).to_string();
                    audit.log(
                        &user.username,
                        user.role.as_str(),
                        "SYSTEM_POWER",
                        Some("cancel"),
                        &user.client_ip,
                        "FAILED",
                        Some(&err),
                    );
                    HttpResponse::InternalServerError().json(err)
                }
                Err(e) => HttpResponse::InternalServerError().json(e.to_string()),
            }
        }
        _ => HttpResponse::BadRequest().json("Invalid action specified."),
    }
}

fn get_memory_metrics_kb() -> (u64, u64, u64, u64) {
    let mut total = 0;
    let mut available = 0;
    let mut swap_total = 0;
    let mut swap_free = 0;

    if let Ok(content) = std::fs::read_to_string("/proc/meminfo") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                match parts[0] {
                    "MemTotal:" => total = parts[1].parse().unwrap_or(0),
                    "MemAvailable:" => available = parts[1].parse().unwrap_or(0),
                    "SwapTotal:" => swap_total = parts[1].parse().unwrap_or(0),
                    "SwapFree:" => swap_free = parts[1].parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
    }
    (total, available, swap_total, swap_free)
}

fn write_kernel_tunable(path: &str, val: &str) -> std::io::Result<std::process::Output> {
    use std::io::Write;
    let mut child = crate::drivers::cmd::privileged_std("tee", &[path])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(val.as_bytes());
        let _ = stdin.write_all(b"\n");
    }

    child.wait_with_output()
}

fn do_memory_flush() -> MaintenanceResult {
    let (_, avail_before, _, _) = get_memory_metrics_kb();

    let _ = Command::new("sync").status();
    let drop_res = write_kernel_tunable("/proc/sys/vm/drop_caches", "3");
    let _ = write_kernel_tunable("/proc/sys/vm/compact_memory", "1");

    let (_, avail_after, _, _) = get_memory_metrics_kb();
    let freed_kb = avail_after.saturating_sub(avail_before);
    let freed_mb = (freed_kb as f64) / 1024.0;

    match drop_res {
        Ok(output) if output.status.success() => {
            let msg = if freed_mb > 1.0 {
                format!("RAM Flushed: {:.1} MB cache memory reclaimed.", freed_mb)
            } else {
                "RAM Flushed successfully. PageCache, dentries, and inodes cleared.".to_string()
            };
            let details = format!(
                "Kernel drop_caches (mode 3) executed successfully.\nAvailable RAM before: {:.1} MB\nAvailable RAM after: {:.1} MB\nReclaimed: {:.1} MB",
                avail_before as f64 / 1024.0,
                avail_after as f64 / 1024.0,
                freed_mb
            );
            MaintenanceResult {
                success: true,
                action: "memory_flush".to_string(),
                message: msg,
                details,
                freed_mb: Some(freed_mb),
            }
        }
        Ok(output) => {
            let err = String::from_utf8_lossy(&output.stderr).to_string();
            MaintenanceResult {
                success: false,
                action: "memory_flush".to_string(),
                message: "Failed to drop caches. Sudo privileges may be required.".to_string(),
                details: err,
                freed_mb: None,
            }
        }
        Err(e) => MaintenanceResult {
            success: false,
            action: "memory_flush".to_string(),
            message: format!("Failed to execute drop_caches: {}", e),
            details: e.to_string(),
            freed_mb: None,
        },
    }
}

fn do_cache_clean() -> MaintenanceResult {
    let (_, avail_before, _, _) = get_memory_metrics_kb();
    let mut logs = Vec::new();
    let mut any_success = false;
    let mut any_failure = false;

    let run_clean = |prog: &str,
                     args: &[&str],
                     ok_msg: &str,
                     logs: &mut Vec<String>,
                     any_success: &mut bool,
                     any_failure: &mut bool| {
        match crate::drivers::cmd::privileged_std(prog, args).output() {
            Ok(out) if out.status.success() => {
                *any_success = true;
                logs.push(ok_msg.to_string());
            }
            Ok(out) => {
                *any_failure = true;
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                logs.push(format!("{} clean failed: {}", prog, err));
            }
            Err(e) => {
                *any_failure = true;
                logs.push(format!("{} clean failed: {}", prog, e));
            }
        }
    };

    // 1. Package manager cache cleaning
    if crate::drivers::cmd::command_exists("apt-get") {
        run_clean(
            "apt-get",
            &["clean"],
            "Cleaned APT package cache archives.",
            &mut logs,
            &mut any_success,
            &mut any_failure,
        );
        let _ = crate::drivers::cmd::privileged_std("apt-get", &["autoclean"]).output();
    } else if crate::drivers::cmd::command_exists("dnf") {
        run_clean(
            "dnf",
            &["clean", "all"],
            "Cleaned DNF package cache archives.",
            &mut logs,
            &mut any_success,
            &mut any_failure,
        );
    } else if crate::drivers::cmd::command_exists("pacman") {
        run_clean(
            "pacman",
            &["-Sc", "--noconfirm"],
            "Cleaned Pacman package cache archives.",
            &mut logs,
            &mut any_success,
            &mut any_failure,
        );
    } else if crate::drivers::cmd::command_exists("zypper") {
        run_clean(
            "zypper",
            &["clean", "--all"],
            "Cleaned Zypper package cache archives.",
            &mut logs,
            &mut any_success,
            &mut any_failure,
        );
    } else if crate::drivers::cmd::command_exists("apk") {
        run_clean(
            "apk",
            &["cache", "clean"],
            "Cleaned APK package cache archives.",
            &mut logs,
            &mut any_success,
            &mut any_failure,
        );
    }

    // 2. Systemd journal logs vacuum (> 3 days)
    if crate::drivers::cmd::command_exists("journalctl") {
        match crate::drivers::cmd::privileged_std("journalctl", &["--vacuum-time=3d"]).output() {
            Ok(j) if j.status.success() => {
                any_success = true;
                let s = String::from_utf8_lossy(&j.stdout).trim().to_string();
                if !s.is_empty() {
                    logs.push(format!(
                        "Journalctl vacuum: {}",
                        s.lines().last().unwrap_or(&s)
                    ));
                } else {
                    logs.push("Vacuumed systemd journal logs older than 3 days.".to_string());
                }
            }
            Ok(j) => {
                any_failure = true;
                logs.push(format!(
                    "Journalctl vacuum failed: {}",
                    String::from_utf8_lossy(&j.stderr).trim()
                ));
            }
            Err(e) => {
                any_failure = true;
                logs.push(format!("Journalctl vacuum failed: {}", e));
            }
        }
    }

    // 3. Drop filesystem caches
    let _ = Command::new("sync").status();
    match write_kernel_tunable("/proc/sys/vm/drop_caches", "3") {
        Ok(o) if o.status.success() => {
            any_success = true;
            logs.push("Dropped kernel PageCache, dentries, and inode caches.".to_string());
        }
        Ok(o) => {
            any_failure = true;
            logs.push(format!(
                "drop_caches failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        Err(e) => {
            any_failure = true;
            logs.push(format!("drop_caches failed: {}", e));
        }
    }

    let (_, avail_after, _, _) = get_memory_metrics_kb();
    let freed_kb = avail_after.saturating_sub(avail_before);
    let freed_mb = (freed_kb as f64) / 1024.0;

    let msg = if !any_success && any_failure {
        "System cache cleanup failed (insufficient privileges).".to_string()
    } else if freed_mb > 1.0 {
        format!(
            "System Cache Cleaned: Package archives, journal logs, and {:.1} MB RAM freed.",
            freed_mb
        )
    } else {
        "System Cache Cleaned: Package archives and system journal logs vacuumed.".to_string()
    };

    MaintenanceResult {
        success: any_success,
        action: "cache_clean".to_string(),
        message: msg,
        details: logs.join("\n"),
        freed_mb: Some(freed_mb),
    }
}

fn do_swap_flush() -> MaintenanceResult {
    let (_, avail_kb, swap_total, swap_free) = get_memory_metrics_kb();
    let swap_used = swap_total.saturating_sub(swap_free);

    if swap_used == 0 {
        return MaintenanceResult {
            success: true,
            action: "swap_flush".to_string(),
            message: "Swap is currently empty. No flush required.".to_string(),
            details: "Used swap is 0 kB.".to_string(),
            freed_mb: None,
        };
    }

    if avail_kb < swap_used + (150 * 1024) {
        return MaintenanceResult {
            success: false,
            action: "swap_flush".to_string(),
            message: format!(
                "Swap flush skipped: Available RAM ({:.0} MB) is too low to safely hold Swap ({:.0} MB).",
                avail_kb as f64 / 1024.0,
                swap_used as f64 / 1024.0
            ),
            details: "Flushing swap requires sufficient free physical memory to avoid triggering OOM (Out Of Memory).".to_string(),
            freed_mb: None,
        };
    }

    let res = (|| -> std::io::Result<std::process::Output> {
        let off = crate::drivers::cmd::privileged_std("swapoff", &["-a"]).output()?;
        if !off.status.success() {
            return Ok(off);
        }
        crate::drivers::cmd::privileged_std("swapon", &["-a"]).output()
    })();

    match res {
        Ok(o) if o.status.success() => MaintenanceResult {
            success: true,
            action: "swap_flush".to_string(),
            message: format!(
                "Swap Flushed: {:.1} MB returned to RAM.",
                swap_used as f64 / 1024.0
            ),
            details: "swapoff -a && swapon -a completed successfully.".to_string(),
            freed_mb: Some(swap_used as f64 / 1024.0),
        },
        Ok(o) => MaintenanceResult {
            success: false,
            action: "swap_flush".to_string(),
            message: "Swap flush failed.".to_string(),
            details: String::from_utf8_lossy(&o.stderr).to_string(),
            freed_mb: None,
        },
        Err(e) => MaintenanceResult {
            success: false,
            action: "swap_flush".to_string(),
            message: format!("Failed to execute swap flush: {}", e),
            details: e.to_string(),
            freed_mb: None,
        },
    }
}

fn do_trim() -> MaintenanceResult {
    let res = crate::drivers::cmd::privileged_std("fstrim", &["-av"]).output();
    match res {
        Ok(o) if o.status.success() => {
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            MaintenanceResult {
                success: true,
                action: "trim".to_string(),
                message: "SSD TRIM completed successfully.".to_string(),
                details: out,
                freed_mb: None,
            }
        }
        Ok(o) => MaintenanceResult {
            success: false,
            action: "trim".to_string(),
            message: "SSD TRIM failed or not supported on this filesystem.".to_string(),
            details: String::from_utf8_lossy(&o.stderr).to_string(),
            freed_mb: None,
        },
        Err(e) => MaintenanceResult {
            success: false,
            action: "trim".to_string(),
            message: format!("Failed to execute fstrim: {}", e),
            details: e.to_string(),
            freed_mb: None,
        },
    }
}

pub async fn handle_maintenance_action(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    payload: web::Json<MaintenanceAction>,
) -> impl Responder {
    if user.require_admin().is_err() {
        audit.log_denied(
            &user,
            "SYSTEM_MAINTENANCE",
            Some(&payload.action),
            Some("Requires Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let action = payload.action.clone();

    // Execute in tokio blocking pool to prevent blocking actix worker threads
    let result = actix_web::web::block(move || match action.as_str() {
        "memory_flush" => do_memory_flush(),
        "cache_clean" => do_cache_clean(),
        "swap_flush" => do_swap_flush(),
        "trim" => do_trim(),
        "full_clean" => {
            let c = do_cache_clean();
            let m = do_memory_flush();
            let t = do_trim();
            let s = do_swap_flush();
            let total_freed = m.freed_mb.unwrap_or(0.0) + c.freed_mb.unwrap_or(0.0);
            MaintenanceResult {
                success: true,
                action: "full_clean".to_string(),
                message: format!("Full Cleanup Complete: {:.1} MB RAM freed, caches purged, and TRIM executed.", total_freed),
                details: format!(
                    "--- Cache Clean ---\n{}\n\n--- Memory Flush ---\n{}\n\n--- SSD Trim ---\n{}\n\n--- Swap Flush ---\n{}",
                    c.details, m.details, t.details, s.details
                ),
                freed_mb: Some(total_freed),
            }
        }
        _ => MaintenanceResult {
            success: false,
            action,
            message: "Invalid maintenance action specified.".to_string(),
            details: String::new(),
            freed_mb: None,
        },
    }).await;

    match result {
        Ok(res) => {
            if res.success {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "SYSTEM_MAINTENANCE",
                    Some(&payload.action),
                    &user.client_ip,
                    "SUCCESS",
                    Some(&res.message),
                );
                HttpResponse::Ok().json(res)
            } else {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "SYSTEM_MAINTENANCE",
                    Some(&payload.action),
                    &user.client_ip,
                    "FAILED",
                    Some(&res.message),
                );
                HttpResponse::BadRequest().json(res)
            }
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_MAINTENANCE",
                Some(&payload.action),
                &user.client_ip,
                "FAILED",
                Some(&e.to_string()),
            );
            HttpResponse::InternalServerError().json(MaintenanceResult {
                success: false,
                action: payload.action.clone(),
                message: format!("Maintenance task failed: {}", e),
                details: e.to_string(),
                freed_mb: None,
            })
        }
    }
}
