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

pub async fn get_dns_info() -> impl Responder {
    let result = tokio::task::spawn_blocking(|| {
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
                    return Ok(stats);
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
                "systemd-resolved is not available; /etc/resolv.conf has no active entries."
                    .to_string()
            } else {
                format!(
                    "systemd-resolved is not available on this host.\n\n/etc/resolv.conf:\n{}",
                    lines.join("\n")
                )
            };
            return Ok(body);
        }

        Err(
            "DNS resolver statistics are unavailable on this host (systemd-resolved not running)."
                .to_string(),
        )
    })
    .await;

    match result {
        Ok(Ok(stats)) => HttpResponse::Ok().json(DnsInfo { stats }),
        Ok(Err(stats)) => HttpResponse::Ok().json(DnsInfo { stats }),
        Err(_) => HttpResponse::Ok().json(DnsInfo {
            stats:
                "DNS resolver statistics are unavailable on this host (systemd-resolved not running)."
                    .to_string(),
        }),
    }
}

#[derive(Debug)]
enum FlushDnsError {
    Unavailable(String),
    Failed(String),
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

    let result = tokio::task::spawn_blocking(|| -> Result<(), FlushDnsError> {
        let has_cmd = |bin: &str| {
            Command::new("which")
                .arg(bin)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };

        let (bin, args): (&str, &[&str]) = if has_cmd("resolvectl") {
            ("sudo", &["-n", "resolvectl", "flush-caches"])
        } else if has_cmd("systemd-resolve") {
            ("sudo", &["-n", "systemd-resolve", "--flush-caches"])
        } else if has_cmd("nscd") {
            ("sudo", &["-n", "nscd", "-i", "hosts"])
        } else {
            return Err(FlushDnsError::Unavailable(
                "DNS cache flush is unavailable on this host (systemd-resolved / resolvectl is not installed)."
                    .to_string(),
            ));
        };

        let output = Command::new(bin)
            .args(args)
            .output()
            .map_err(|e| FlushDnsError::Failed(e.to_string()))?;

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("command not found")
            || lower.contains("not found")
            || lower.contains("could not activate remote peer")
            || lower.contains("unit dbus-org.freedesktop.resolve1")
            || lower.contains("not running")
            || lower.contains("failed to flush caches")
        {
            return Err(FlushDnsError::Unavailable(
                "DNS cache flush is unavailable on this host (systemd-resolved service is not running)."
                    .to_string(),
            ));
        }

        Err(FlushDnsError::Failed(if stderr.is_empty() {
            "Failed to flush DNS cache".to_string()
        } else {
            stderr
        }))
    })
    .await;

    match result {
        Ok(Ok(())) => {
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
        }
        Ok(Err(FlushDnsError::Unavailable(msg))) => {
            log::warn!("DNS flush unavailable: {}", msg);
            audit.log(
                &user.username,
                user.role.as_str(),
                "DNS_FLUSH",
                None,
                &user.client_ip,
                "FAILED",
                Some(&msg),
            );
            HttpResponse::BadRequest().json(msg)
        }
        Ok(Err(FlushDnsError::Failed(err))) => {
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
        Err(e) => {
            log::error!("DNS flush task error: {}", e);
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
