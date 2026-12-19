use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use sysinfo::System;

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct BoardInfo {
    pub sys_vendor: Option<String>,
    pub product_name: Option<String>,
    pub board_vendor: Option<String>,
    pub board_name: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuCacheInfo {
    pub level: u8,
    pub cache_type: String,
    pub size_kb: u64,
    pub ways_of_associativity: Option<u32>,
    pub coherency_line_size: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuHardwareInfo {
    pub brand: String,
    pub vendor_id: String,
    pub physical_cores: usize,
    pub logical_threads: usize,
    pub base_mhz: Option<u64>,
    pub max_mhz: Option<u64>,
    pub caches: Vec<CpuCacheInfo>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuHardwareSpec {
    pub name: String,
    pub vendor: String,
    pub pci_id: String,
    pub vram_total: u64,
    pub driver_version: Option<String>,
    pub pcie_link_speed: Option<String>,
    pub pcie_link_width: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkInterfaceHardware {
    pub name: String,
    pub mac_address: Option<String>,
    pub driver: Option<String>,
    pub operstate: String,
    pub speed_mbps: Option<u64>,
    pub duplex: Option<String>,
    pub mtu: Option<u32>,
    pub is_wireless: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageDeviceHardware {
    pub name: String,
    pub model: Option<String>,
    pub vendor: Option<String>,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub size_bytes: u64,
    pub device_type: String,
    pub logical_block_size: Option<u32>,
    pub physical_block_size: Option<u32>,
    pub read_ahead_kb: Option<u64>,
    pub write_cache: Option<String>,
    pub scheduler: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct HardwareInventory {
    pub board: BoardInfo,
    pub cpu: CpuHardwareInfo,
    pub gpu_specs: Vec<GpuHardwareSpec>,
    pub network_interfaces: Vec<NetworkInterfaceHardware>,
    pub storage_devices: Vec<StorageDeviceHardware>,
}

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
    #[serde(default)]
    pub hardware: HardwareInventory,
}

#[derive(Serialize)]
pub struct DnsInfo {
    pub stats: String,
}

pub async fn get_detailed_info(data: web::Data<crate::api::monitor::AppState>) -> impl Responder {
    let (
        cpu_count,
        physical_cores,
        total_memory,
        used_memory,
        total_swap,
        used_swap,
        cpu_brand,
        cpu_vendor,
        cpu_freq_mhz,
    ) = {
        let mut sys = data.sys.lock().unwrap_or_else(|e| e.into_inner());
        sys.refresh_memory();
        let first_cpu = sys.cpus().first();
        let logical = sys.cpus().len();
        let physical = sys.physical_core_count().unwrap_or(logical);
        (
            logical,
            physical,
            sys.total_memory(),
            sys.used_memory(),
            sys.total_swap(),
            sys.used_swap(),
            first_cpu
                .map(|c| c.brand().trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Unknown".to_string()),
            first_cpu
                .map(|c| c.vendor_id().trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Unknown".to_string()),
            first_cpu.map(|c| c.frequency()).filter(|&f| f > 0),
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

    // Fetch GPU stats
    let gpus = crate::api::monitor::get_gpu_stats();
    let gpu_temp = gpus
        .iter()
        .map(|g| g.temp)
        .filter(|t| *t > 0.0)
        .max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let hardware = collect_hardware_inventory(
        &cpu_brand,
        &cpu_vendor,
        physical_cores,
        cpu_count,
        cpu_freq_mhz,
        &gpus,
    );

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
        hardware,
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

// ============================================================================
// Static Hardware Inventory (sysfs / DMI / PCI / Net / Block)
// ============================================================================

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_u64_sysfs(path: &Path) -> Option<u64> {
    read_trimmed(path).and_then(|s| s.parse::<u64>().ok())
}

fn read_u32_sysfs(path: &Path) -> Option<u32> {
    read_trimmed(path).and_then(|s| s.parse::<u32>().ok())
}

/// Read DMI motherboard/BIOS metadata from a sysfs DMI directory (typically `/sys/class/dmi/id`).
pub fn read_board_info_from(dmi_dir: &Path) -> BoardInfo {
    BoardInfo {
        sys_vendor: read_trimmed(&dmi_dir.join("sys_vendor")),
        product_name: read_trimmed(&dmi_dir.join("product_name")),
        board_vendor: read_trimmed(&dmi_dir.join("board_vendor")),
        board_name: read_trimmed(&dmi_dir.join("board_name")),
        bios_version: read_trimmed(&dmi_dir.join("bios_version")),
        bios_date: read_trimmed(&dmi_dir.join("bios_date")),
    }
}

/// Parse a sysfs cache size string like `"48K"`, `"1024K"`, `"32M"`, or `"4096"` into kilobytes.
fn parse_cache_size_kb(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let last = trimmed.chars().last()?;
    if last.is_ascii_digit() {
        return trimmed.parse::<u64>().ok();
    }
    let num: u64 = trimmed[..trimmed.len() - last.len_utf8()]
        .trim()
        .parse()
        .ok()?;
    match last.to_ascii_uppercase() {
        'K' => Some(num),
        'M' => Some(num.saturating_mul(1024)),
        'G' => Some(num.saturating_mul(1024 * 1024)),
        _ => None,
    }
}

/// Read CPU cache hierarchy from `/sys/devices/system/cpu/cpu0/cache` (or test directory).
pub fn read_cpu_caches_from(cache_root: &Path) -> Vec<CpuCacheInfo> {
    let mut caches = Vec::new();
    let Ok(entries) = std::fs::read_dir(cache_root) else {
        return caches;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("index") {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        let Some(level) = read_trimmed(&path.join("level")).and_then(|s| s.parse::<u8>().ok())
        else {
            continue;
        };
        let Some(cache_type) = read_trimmed(&path.join("type")) else {
            continue;
        };
        let Some(size_kb) = read_trimmed(&path.join("size")).and_then(|s| parse_cache_size_kb(&s))
        else {
            continue;
        };

        caches.push(CpuCacheInfo {
            level,
            cache_type,
            size_kb,
            ways_of_associativity: read_u32_sysfs(&path.join("ways_of_associativity")),
            coherency_line_size: read_u32_sysfs(&path.join("coherency_line_size")),
        });
    }

    caches.sort_by(|a, b| {
        a.level
            .cmp(&b.level)
            .then_with(|| a.cache_type.cmp(&b.cache_type))
    });
    caches
}

/// Read `(base_mhz, max_mhz)` from `/sys/devices/system/cpu/cpu0/cpufreq`, falling back to `sysinfo` MHz.
pub fn read_cpu_freqs_from(
    cpufreq_dir: &Path,
    fallback_mhz: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let base_mhz = read_u64_sysfs(&cpufreq_dir.join("base_frequency"))
        .or_else(|| read_u64_sysfs(&cpufreq_dir.join("cpuinfo_min_freq")))
        .map(|khz| khz / 1000)
        .filter(|&mhz| mhz > 0)
        .or(fallback_mhz);

    let max_mhz = read_u64_sysfs(&cpufreq_dir.join("cpuinfo_max_freq"))
        .or_else(|| read_u64_sysfs(&cpufreq_dir.join("scaling_max_freq")))
        .map(|khz| khz / 1000)
        .filter(|&mhz| mhz > 0)
        .or(base_mhz);

    (base_mhz, max_mhz)
}

fn query_nvidia_driver_version(pci_id: &str) -> Option<String> {
    let try_direct = Command::new("nvidia-smi")
        .args([
            "-i",
            pci_id,
            "--query-gpu=driver_version",
            "--format=csv,noheader,nounits",
        ])
        .output();

    if let Ok(out) = try_direct {
        if out.status.success() {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }

    // Fallback without -i in case PCI ID format differs
    if let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=driver_version",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if out.status.success() {
            if let Some(first) = String::from_utf8_lossy(&out.stdout).lines().next() {
                let v = first.trim().to_string();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }

    None
}

fn read_gpu_specs_from(
    pci_devices_dir: &Path,
    gpus: &[crate::api::monitor::GpuStats],
) -> Vec<GpuHardwareSpec> {
    gpus.iter()
        .map(|gpu| {
            let dev_dir = pci_devices_dir.join(&gpu.pci_id);
            let pcie_link_speed = if gpu.pci_id.is_empty() {
                None
            } else {
                read_trimmed(&dev_dir.join("current_link_speed"))
            };
            let pcie_link_width = if gpu.pci_id.is_empty() {
                None
            } else {
                read_u32_sysfs(&dev_dir.join("current_link_width"))
            };

            let driver_version = if gpu.vendor.eq_ignore_ascii_case("NVIDIA") {
                query_nvidia_driver_version(&gpu.pci_id).or_else(|| {
                    std::fs::read_link(dev_dir.join("driver"))
                        .ok()
                        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                })
            } else if !gpu.pci_id.is_empty() {
                std::fs::read_link(dev_dir.join("driver"))
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            } else {
                None
            };

            GpuHardwareSpec {
                name: gpu.name.clone(),
                vendor: gpu.vendor.clone(),
                pci_id: gpu.pci_id.clone(),
                vram_total: gpu.vram_total,
                driver_version,
                pcie_link_speed,
                pcie_link_width,
            }
        })
        .collect()
}

/// Read network interface hardware specs from `/sys/class/net` (skipping `lo`).
pub fn read_network_interfaces_from(net_root: &Path) -> Vec<NetworkInterfaceHardware> {
    let mut interfaces = Vec::new();
    let Ok(entries) = std::fs::read_dir(net_root) else {
        return interfaces;
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "lo" {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        let mac_address = read_trimmed(&path.join("address"));
        let driver = std::fs::read_link(path.join("device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
        let operstate =
            read_trimmed(&path.join("operstate")).unwrap_or_else(|| "unknown".to_string());
        let speed_mbps = read_trimmed(&path.join("speed"))
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u64);
        let duplex = read_trimmed(&path.join("duplex"));
        let mtu = read_u32_sysfs(&path.join("mtu"));
        let is_wireless = path.join("wireless").is_dir();

        interfaces.push(NetworkInterfaceHardware {
            name,
            mac_address,
            driver,
            operstate,
            speed_mbps,
            duplex,
            mtu,
            is_wireless,
        });
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    interfaces
}

fn is_physical_block_name(name: &str) -> bool {
    name.starts_with("sd")
        || name.starts_with("nvme")
        || name.starts_with("hd")
        || name.starts_with("vd")
}

/// Parse active I/O scheduler from `/sys/block/<dev>/queue/scheduler` (e.g. `"none [kyber] bfq"` -> `"kyber"`).
fn parse_active_scheduler(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(start) = trimmed.find('[') {
        if let Some(end) = trimmed[start + 1..].find(']') {
            let active = trimmed[start + 1..start + 1 + end].trim();
            if !active.is_empty() {
                return Some(active.to_string());
            }
        }
    }
    Some(trimmed.to_string())
}

/// Read physical storage device hardware specs from `/sys/block`.
pub fn read_storage_devices_from(block_root: &Path) -> Vec<StorageDeviceHardware> {
    let mut devices = Vec::new();
    let Ok(entries) = std::fs::read_dir(block_root) else {
        return devices;
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_physical_block_name(&name) {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        let dev_dir = path.join("device");
        let queue_dir = path.join("queue");

        let size_sectors = read_u64_sysfs(&path.join("size")).unwrap_or(0);
        let size_bytes = size_sectors.saturating_mul(512);

        let rotational = read_u64_sysfs(&queue_dir.join("rotational"));
        let device_type = if name.starts_with("nvme") {
            "NVMe SSD".to_string()
        } else if name.starts_with("vd") {
            "Virtual".to_string()
        } else if rotational == Some(0) {
            "SATA SSD".to_string()
        } else {
            "HDD".to_string()
        };

        let model = read_trimmed(&dev_dir.join("model"));
        let vendor = read_trimmed(&dev_dir.join("vendor"));
        let serial = read_trimmed(&dev_dir.join("serial"));
        let firmware = read_trimmed(&dev_dir.join("firmware_rev"))
            .or_else(|| read_trimmed(&dev_dir.join("rev")));

        let logical_block_size = read_u32_sysfs(&queue_dir.join("logical_block_size"));
        let physical_block_size = read_u32_sysfs(&queue_dir.join("physical_block_size"));
        let read_ahead_kb = read_u64_sysfs(&queue_dir.join("read_ahead_kb"));
        let write_cache = read_trimmed(&queue_dir.join("write_cache"));
        let scheduler =
            read_trimmed(&queue_dir.join("scheduler")).and_then(|s| parse_active_scheduler(&s));

        devices.push(StorageDeviceHardware {
            name,
            model,
            vendor,
            serial,
            firmware,
            size_bytes,
            device_type,
            logical_block_size,
            physical_block_size,
            read_ahead_kb,
            write_cache,
            scheduler,
        });
    }

    devices.sort_by(|a, b| a.name.cmp(&b.name));
    devices
}

fn collect_hardware_inventory(
    cpu_brand: &str,
    cpu_vendor: &str,
    physical_cores: usize,
    logical_threads: usize,
    fallback_mhz: Option<u64>,
    gpus: &[crate::api::monitor::GpuStats],
) -> HardwareInventory {
    let board = read_board_info_from(Path::new("/sys/class/dmi/id"));
    let (base_mhz, max_mhz) = read_cpu_freqs_from(
        Path::new("/sys/devices/system/cpu/cpu0/cpufreq"),
        fallback_mhz,
    );
    let caches = read_cpu_caches_from(Path::new("/sys/devices/system/cpu/cpu0/cache"));

    let cpu = CpuHardwareInfo {
        brand: cpu_brand.to_string(),
        vendor_id: cpu_vendor.to_string(),
        physical_cores,
        logical_threads,
        base_mhz,
        max_mhz,
        caches,
    };

    let gpu_specs = read_gpu_specs_from(Path::new("/sys/bus/pci/devices"), gpus);
    let network_interfaces = read_network_interfaces_from(Path::new("/sys/class/net"));
    let storage_devices = read_storage_devices_from(Path::new("/sys/block"));

    HardwareInventory {
        board,
        cpu,
        gpu_specs,
        network_interfaces,
        storage_devices,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wadm_sys_test_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn test_read_board_info_from_sysfs() {
        let dir = make_temp_dir("dmi");
        fs::write(dir.join("sys_vendor"), "ASUSTeK COMPUTER INC.\n").unwrap();
        fs::write(dir.join("product_name"), "ROG STRIX\n").unwrap();
        fs::write(dir.join("board_vendor"), "ASUSTeK\n").unwrap();
        fs::write(dir.join("board_name"), "B650E-F\n").unwrap();
        fs::write(dir.join("bios_version"), "2613\n").unwrap();
        fs::write(dir.join("bios_date"), "04/12/2024\n").unwrap();

        let board = read_board_info_from(&dir);
        assert_eq!(board.sys_vendor.as_deref(), Some("ASUSTeK COMPUTER INC."));
        assert_eq!(board.product_name.as_deref(), Some("ROG STRIX"));
        assert_eq!(board.board_vendor.as_deref(), Some("ASUSTeK"));
        assert_eq!(board.board_name.as_deref(), Some("B650E-F"));
        assert_eq!(board.bios_version.as_deref(), Some("2613"));
        assert_eq!(board.bios_date.as_deref(), Some("04/12/2024"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_cpu_caches_and_freqs() {
        let dir = make_temp_dir("cpu");
        let cache_dir = dir.join("cache");
        fs::create_dir_all(cache_dir.join("index0")).unwrap();
        fs::write(cache_dir.join("index0/level"), "1\n").unwrap();
        fs::write(cache_dir.join("index0/type"), "Data\n").unwrap();
        fs::write(cache_dir.join("index0/size"), "48K\n").unwrap();
        fs::write(cache_dir.join("index0/ways_of_associativity"), "12\n").unwrap();
        fs::write(cache_dir.join("index0/coherency_line_size"), "64\n").unwrap();

        fs::create_dir_all(cache_dir.join("index3")).unwrap();
        fs::write(cache_dir.join("index3/level"), "3\n").unwrap();
        fs::write(cache_dir.join("index3/type"), "Unified\n").unwrap();
        fs::write(cache_dir.join("index3/size"), "32M\n").unwrap();

        let caches = read_cpu_caches_from(&cache_dir);
        assert_eq!(caches.len(), 2);
        assert_eq!(caches[0].level, 1);
        assert_eq!(caches[0].cache_type, "Data");
        assert_eq!(caches[0].size_kb, 48);
        assert_eq!(caches[0].ways_of_associativity, Some(12));
        assert_eq!(caches[0].coherency_line_size, Some(64));
        assert_eq!(caches[1].level, 3);
        assert_eq!(caches[1].size_kb, 32 * 1024);

        let freq_dir = dir.join("cpufreq");
        fs::create_dir_all(&freq_dir).unwrap();
        fs::write(freq_dir.join("base_frequency"), "3800000\n").unwrap();
        fs::write(freq_dir.join("cpuinfo_max_freq"), "5100000\n").unwrap();
        let (base, max) = read_cpu_freqs_from(&freq_dir, Some(3600));
        assert_eq!(base, Some(3800));
        assert_eq!(max, Some(5100));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_network_interfaces_from_sysfs() {
        let dir = make_temp_dir("net");
        let drv_root = make_temp_dir("net_drv");
        fs::create_dir_all(dir.join("lo")).unwrap();

        let eth = dir.join("enp3s0");
        fs::create_dir_all(eth.join("device")).unwrap();
        let drv_target = drv_root.join("r8169");
        fs::create_dir_all(&drv_target).unwrap();
        symlink(&drv_target, eth.join("device/driver")).unwrap();
        fs::write(eth.join("address"), "aa:bb:cc:dd:ee:ff\n").unwrap();
        fs::write(eth.join("operstate"), "up\n").unwrap();
        fs::write(eth.join("speed"), "2500\n").unwrap();
        fs::write(eth.join("duplex"), "full\n").unwrap();
        fs::write(eth.join("mtu"), "1500\n").unwrap();

        let wifi = dir.join("wlo1");
        fs::create_dir_all(wifi.join("wireless")).unwrap();
        fs::write(wifi.join("operstate"), "down\n").unwrap();
        fs::write(wifi.join("speed"), "-1\n").unwrap();

        let nics = read_network_interfaces_from(&dir);
        assert_eq!(nics.len(), 2);
        assert_eq!(nics[0].name, "enp3s0");
        assert_eq!(nics[0].driver.as_deref(), Some("r8169"));
        assert_eq!(nics[0].speed_mbps, Some(2500));
        assert_eq!(nics[0].duplex.as_deref(), Some("full"));
        assert_eq!(nics[0].mtu, Some(1500));
        assert!(!nics[0].is_wireless);

        assert_eq!(nics[1].name, "wlo1");
        assert!(nics[1].is_wireless);
        assert_eq!(nics[1].speed_mbps, None);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&drv_root);
    }

    #[test]
    fn test_read_storage_devices_from_sysfs() {
        let dir = make_temp_dir("block");
        fs::create_dir_all(dir.join("loop0")).unwrap();
        fs::create_dir_all(dir.join("zram0")).unwrap();

        let nvme = dir.join("nvme0n1");
        fs::create_dir_all(nvme.join("device")).unwrap();
        fs::create_dir_all(nvme.join("queue")).unwrap();
        fs::write(nvme.join("size"), "2000409264\n").unwrap();
        fs::write(nvme.join("device/model"), "Samsung SSD 990 PRO 1TB\n").unwrap();
        fs::write(nvme.join("device/serial"), "S73WNJ0X123456\n").unwrap();
        fs::write(nvme.join("device/firmware_rev"), "4B2QJXD7\n").unwrap();
        fs::write(nvme.join("queue/rotational"), "0\n").unwrap();
        fs::write(nvme.join("queue/logical_block_size"), "512\n").unwrap();
        fs::write(nvme.join("queue/physical_block_size"), "512\n").unwrap();
        fs::write(nvme.join("queue/read_ahead_kb"), "128\n").unwrap();
        fs::write(nvme.join("queue/write_cache"), "write back\n").unwrap();
        fs::write(
            nvme.join("queue/scheduler"),
            "none mq-deadline [kyber] bfq\n",
        )
        .unwrap();

        let sda = dir.join("sda");
        fs::create_dir_all(sda.join("device")).unwrap();
        fs::create_dir_all(sda.join("queue")).unwrap();
        fs::write(sda.join("size"), "1000\n").unwrap();
        fs::write(sda.join("device/vendor"), "ATA\n").unwrap();
        fs::write(sda.join("queue/rotational"), "1\n").unwrap();

        let devs = read_storage_devices_from(&dir);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].name, "nvme0n1");
        assert_eq!(devs[0].device_type, "NVMe SSD");
        assert_eq!(devs[0].size_bytes, 2_000_409_264 * 512);
        assert_eq!(devs[0].model.as_deref(), Some("Samsung SSD 990 PRO 1TB"));
        assert_eq!(devs[0].firmware.as_deref(), Some("4B2QJXD7"));
        assert_eq!(devs[0].scheduler.as_deref(), Some("kyber"));
        assert_eq!(devs[0].write_cache.as_deref(), Some("write back"));
        assert_eq!(devs[0].read_ahead_kb, Some(128));

        assert_eq!(devs[1].name, "sda");
        assert_eq!(devs[1].device_type, "HDD");
        assert_eq!(devs[1].vendor.as_deref(), Some("ATA"));

        let _ = fs::remove_dir_all(&dir);
    }
}
