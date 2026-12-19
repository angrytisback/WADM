use crate::drivers::cmd::{command_exists, privileged_std};
use actix_web::{web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command as StdCommand;

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub name: String,
    pub command: String,
    pub installed: bool,
    pub optional: bool,
    pub install_hint: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DependencyReport {
    pub dependencies: Vec<Dependency>,
    pub critical_missing: bool,
}

/// Abstraction over host system inspection for deterministic dependency detection and testing.
pub trait SystemProbe {
    fn command_exists(&self, cmd: &str) -> bool;
    fn path_exists(&self, path: &str) -> bool;
    fn read_to_string(&self, path: &str) -> Option<String>;
    fn list_dir(&self, path: &str) -> Vec<String>;
    fn is_systemd_unit_active(&self, unit: &str) -> bool;
}

/// Live host implementation of [`SystemProbe`] reading `/sys`, `/etc`, `PATH`, and `systemd`.
struct HostSystemProbe;

impl SystemProbe for HostSystemProbe {
    fn command_exists(&self, cmd: &str) -> bool {
        command_exists(cmd)
    }

    fn path_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn read_to_string(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn list_dir(&self, path: &str) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    }

    fn is_systemd_unit_active(&self, unit: &str) -> bool {
        if !command_exists("systemctl") {
            return false;
        }
        StdCommand::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageManager {
    Apt,
    Dnf,
    Pacman,
    Zypper,
    Apk,
}

impl PackageManager {
    fn command_name(self) -> &'static str {
        match self {
            Self::Apt => "apt",
            Self::Dnf => "dnf",
            Self::Pacman => "pacman",
            Self::Zypper => "zypper",
            Self::Apk => "apk",
        }
    }

    fn cli_binary(self) -> &'static str {
        match self {
            Self::Apt => "apt-get",
            Self::Dnf => "dnf",
            Self::Pacman => "pacman",
            Self::Zypper => "zypper",
            Self::Apk => "apk",
        }
    }

    fn install_args_prefix(self) -> Vec<&'static str> {
        match self {
            Self::Apt => vec!["install", "-y"],
            Self::Dnf => vec!["install", "-y"],
            Self::Pacman => vec!["-S", "--noconfirm"],
            Self::Zypper => vec!["--non-interactive", "install"],
            Self::Apk => vec!["add"],
        }
    }

    fn format_install_hint(self, package: &str) -> String {
        match self {
            Self::Apt => format!("sudo apt install {}", package),
            Self::Dnf => format!("sudo dnf install {}", package),
            Self::Pacman => format!("sudo pacman -S {}", package),
            Self::Zypper => format!("sudo zypper install {}", package),
            Self::Apk => format!("apk add {}", package),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct OsRelease {
    id: Option<String>,
    id_like: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct GpuVendors {
    has_pci_devices: bool,
    nvidia: bool,
    intel: bool,
    amd: bool,
}

fn parse_os_release(content: &str) -> OsRelease {
    let mut info = OsRelease::default();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let cleaned = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            match key.trim() {
                "ID" if !cleaned.is_empty() => info.id = Some(cleaned),
                "ID_LIKE" if !cleaned.is_empty() => {
                    info.id_like = cleaned.split_whitespace().map(str::to_string).collect();
                }
                _ => {}
            }
        }
    }
    info
}

fn detect_os_release(probe: &dyn SystemProbe) -> OsRelease {
    probe
        .read_to_string("/etc/os-release")
        .map(|c| parse_os_release(&c))
        .unwrap_or_default()
}

fn preferred_pm_for_os(os: &OsRelease) -> Option<PackageManager> {
    let candidates = os.id.iter().chain(os.id_like.iter()).map(String::as_str);

    for id in candidates {
        match id {
            "debian" | "ubuntu" | "linuxmint" | "pop" | "kali" | "raspbian" => {
                return Some(PackageManager::Apt);
            }
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" => {
                return Some(PackageManager::Dnf);
            }
            "arch" | "manjaro" | "endeavouros" | "garuda" => {
                return Some(PackageManager::Pacman);
            }
            "opensuse" | "opensuse-tumbleweed" | "opensuse-leap" | "sles" | "suse" => {
                return Some(PackageManager::Zypper);
            }
            "alpine" => {
                return Some(PackageManager::Apk);
            }
            _ => {}
        }
    }
    None
}

fn is_pm_available(probe: &dyn SystemProbe, pm: PackageManager) -> bool {
    match pm {
        PackageManager::Apt => probe.command_exists("apt-get") || probe.command_exists("apt"),
        PackageManager::Dnf => probe.command_exists("dnf"),
        PackageManager::Pacman => probe.command_exists("pacman"),
        PackageManager::Zypper => probe.command_exists("zypper"),
        PackageManager::Apk => probe.command_exists("apk"),
    }
}

fn detect_package_manager(probe: &dyn SystemProbe, os: &OsRelease) -> Option<PackageManager> {
    if let Some(preferred) = preferred_pm_for_os(os) {
        if is_pm_available(probe, preferred) {
            return Some(preferred);
        }
    }
    [
        PackageManager::Apt,
        PackageManager::Dnf,
        PackageManager::Pacman,
        PackageManager::Zypper,
        PackageManager::Apk,
    ]
    .into_iter()
    .find(|&pm| is_pm_available(probe, pm))
}

/// Resolve `(package_name, binary_check)` for a dependency on a specific package manager.
fn resolve_package_spec(name: &str, pm: PackageManager) -> Option<(&'static str, &'static str)> {
    let spec = match (name, pm) {
        ("PCI Utilities", _) => ("pciutils", "lspci"),
        ("Network Tools", PackageManager::Dnf) => ("iproute", "ss"),
        ("Network Tools", _) => ("iproute2", "ss"),
        ("S.M.A.R.T. Tools", _) => ("smartmontools", "smartctl"),
        ("UFW Firewall", _) => ("ufw", "ufw"),
        ("Firewalld", _) => ("firewalld", "firewall-cmd"),
        ("nftables", _) => ("nftables", "nft"),
        ("iptables", _) => ("iptables", "iptables"),
        ("Lm-Sensors", PackageManager::Apt | PackageManager::Apk) => ("lm-sensors", "sensors"),
        ("Lm-Sensors", PackageManager::Dnf | PackageManager::Pacman) => ("lm_sensors", "sensors"),
        ("Lm-Sensors", PackageManager::Zypper) => ("sensors", "sensors"),
        ("Docker", PackageManager::Apt) => ("docker.io", "docker"),
        ("Docker", _) => ("docker", "docker"),
        ("Podman", _) => ("podman", "podman"),
        ("NVIDIA SMI", PackageManager::Apt) => ("nvidia-utils-535", "nvidia-smi"),
        ("NVIDIA SMI", PackageManager::Dnf) => ("xorg-x11-drv-nvidia-cuda", "nvidia-smi"),
        ("NVIDIA SMI", PackageManager::Pacman) => ("nvidia-utils", "nvidia-smi"),
        ("NVIDIA SMI", PackageManager::Zypper) => ("nvidia-compute-utils-G06", "nvidia-smi"),
        ("NVIDIA SMI", PackageManager::Apk) => ("nvidia-smi", "nvidia-smi"),
        ("Intel GPU Tools", PackageManager::Dnf | PackageManager::Apk) => {
            ("igt-gpu-tools", "intel_gpu_top")
        }
        ("Intel GPU Tools", _) => ("intel-gpu-tools", "intel_gpu_top"),
        ("ROCm SMI (AMD)", PackageManager::Pacman) => ("rocm-smi-lib", "rocm-smi"),
        ("ROCm SMI (AMD)", _) => ("rocm-smi", "rocm-smi"),
        _ => return None,
    };
    Some(spec)
}

fn build_install_hint(name: &str, pm: Option<PackageManager>, fallback: &str) -> String {
    if let Some(pm) = pm {
        if let Some((pkg, _)) = resolve_package_spec(name, pm) {
            return pm.format_install_hint(pkg);
        }
    }
    fallback.to_string()
}

fn detect_gpu_vendors(probe: &dyn SystemProbe) -> GpuVendors {
    let pci_entries = probe.list_dir("/sys/bus/pci/devices");
    let mut vendors = GpuVendors {
        has_pci_devices: !pci_entries.is_empty(),
        ..Default::default()
    };

    for entry in &pci_entries {
        let base = format!("/sys/bus/pci/devices/{}", entry);
        let Some(class) = probe.read_to_string(&format!("{}/class", base)) else {
            continue;
        };
        let class = class.trim();
        if class.starts_with("0x0300") || class.starts_with("0x0302") || class.starts_with("0x0380")
        {
            if let Some(vendor_id) = probe.read_to_string(&format!("{}/vendor", base)) {
                match vendor_id.trim() {
                    "0x10de" => vendors.nvidia = true,
                    "0x1002" => vendors.amd = true,
                    "0x8086" => vendors.intel = true,
                    _ => {}
                }
            }
        }
    }

    // Fallback to /sys/class/drm/ when PCI sysfs yields no GPUs (e.g. restricted containers).
    if !vendors.nvidia && !vendors.intel && !vendors.amd {
        for entry in probe.list_dir("/sys/class/drm") {
            if !entry.starts_with("card") || entry.contains('-') {
                continue;
            }
            let vendor_path = format!("/sys/class/drm/{}/device/vendor", entry);
            if let Some(vendor_id) = probe.read_to_string(&vendor_path) {
                match vendor_id.trim() {
                    "0x10de" => vendors.nvidia = true,
                    "0x1002" => vendors.amd = true,
                    "0x8086" => vendors.intel = true,
                    _ => {}
                }
            }
        }
    }

    vendors
}

fn is_physical_block_device(name: &str) -> bool {
    const VIRTUAL_PREFIXES: [&str; 9] =
        ["loop", "ram", "zram", "sr", "fd", "dm-", "md", "nbd", "zd"];
    if VIRTUAL_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return false;
    }
    // Exclude paravirtualized VM block devices (vd*, xvd*) which lack SMART support.
    name.starts_with("sd") || name.starts_with("nvme") || name.starts_with("hd")
}

fn has_physical_disks(probe: &dyn SystemProbe) -> bool {
    probe
        .list_dir("/sys/block")
        .iter()
        .any(|name| is_physical_block_device(name))
}

fn has_hardware_sensors(probe: &dyn SystemProbe) -> bool {
    !probe.list_dir("/sys/class/hwmon").is_empty()
        || !probe.list_dir("/sys/class/thermal").is_empty()
}

fn detect_firewall_dependency(probe: &dyn SystemProbe, pm: Option<PackageManager>) -> Dependency {
    let has_ufw = probe.command_exists("ufw") || probe.is_systemd_unit_active("ufw");
    let has_firewalld =
        probe.command_exists("firewall-cmd") || probe.is_systemd_unit_active("firewalld");
    let has_nft = probe.command_exists("nft") || probe.is_systemd_unit_active("nftables");
    let has_iptables = probe.command_exists("iptables") || probe.is_systemd_unit_active("iptables");

    let (name, cmd, installed, fallback) = if has_ufw {
        (
            "UFW Firewall",
            "ufw",
            probe.command_exists("ufw"),
            "Install ufw",
        )
    } else if has_firewalld {
        (
            "Firewalld",
            "firewall-cmd",
            probe.command_exists("firewall-cmd"),
            "Install firewalld",
        )
    } else if has_nft {
        (
            "nftables",
            "nft",
            probe.command_exists("nft"),
            "Install nftables",
        )
    } else if has_iptables {
        (
            "iptables",
            "iptables",
            probe.command_exists("iptables"),
            "Install iptables",
        )
    } else {
        ("UFW Firewall", "ufw", false, "Install ufw")
    };

    Dependency {
        name: name.to_string(),
        command: cmd.to_string(),
        installed,
        optional: true,
        install_hint: if !installed {
            Some(build_install_hint(name, pm, fallback))
        } else {
            None
        },
    }
}

fn detect_container_runtime_dependency(
    probe: &dyn SystemProbe,
    pm: Option<PackageManager>,
) -> Dependency {
    let has_docker = probe.command_exists("docker")
        || probe.path_exists("/var/run/docker.sock")
        || probe.is_systemd_unit_active("docker");
    let has_podman = probe.command_exists("podman")
        || probe.path_exists("/run/podman/podman.sock")
        || probe.is_systemd_unit_active("podman");

    if has_podman && !has_docker {
        let installed =
            probe.command_exists("podman") || probe.path_exists("/run/podman/podman.sock");
        Dependency {
            name: "Podman".to_string(),
            command: "podman".to_string(),
            installed,
            optional: true,
            install_hint: if !installed {
                Some(build_install_hint("Podman", pm, "Install podman"))
            } else {
                None
            },
        }
    } else {
        Dependency {
            name: "Docker".to_string(),
            command: "docker".to_string(),
            installed: has_docker,
            optional: true,
            install_hint: if !has_docker {
                Some(build_install_hint("Docker", pm, "Install Docker engine"))
            } else {
                None
            },
        }
    }
}

fn build_dependency_report(probe: &dyn SystemProbe) -> DependencyReport {
    let mut deps = Vec::new();

    // 1. OS & Package Manager (Critical)
    let os_release = detect_os_release(probe);
    let pm = detect_package_manager(probe, &os_release);
    let has_pm = pm.is_some();

    deps.push(Dependency {
        name: "Package Manager".to_string(),
        command: pm
            .map(PackageManager::command_name)
            .unwrap_or("apt/dnf/pacman/zypper/apk")
            .to_string(),
        installed: has_pm,
        optional: false,
        install_hint: if !has_pm {
            Some("Install apt, dnf, pacman, zypper, or apk".to_string())
        } else {
            None
        },
    });

    // 2. PCI Utilities & GPU Tools (only when PCI devices / matching GPU vendors exist)
    let gpus = detect_gpu_vendors(probe);
    if gpus.has_pci_devices {
        let has_lspci = probe.command_exists("lspci");
        deps.push(Dependency {
            name: "PCI Utilities".to_string(),
            command: "lspci".to_string(),
            installed: has_lspci,
            optional: false,
            install_hint: if !has_lspci {
                Some(build_install_hint(
                    "PCI Utilities",
                    pm,
                    "Install pciutils package",
                ))
            } else {
                None
            },
        });
    }

    // 3. S.M.A.R.T. Tools (only when physical disks exist)
    if has_physical_disks(probe) {
        let has_smart = probe.command_exists("smartctl");
        deps.push(Dependency {
            name: "S.M.A.R.T. Tools".to_string(),
            command: "smartctl".to_string(),
            installed: has_smart,
            optional: true,
            install_hint: if !has_smart {
                Some(build_install_hint(
                    "S.M.A.R.T. Tools",
                    pm,
                    "Install smartmontools",
                ))
            } else {
                None
            },
        });
    }

    // 4. Firewall (dynamically detected host firewall environment)
    deps.push(detect_firewall_dependency(probe, pm));

    // 5. Container Runtime (Docker / Podman)
    deps.push(detect_container_runtime_dependency(probe, pm));

    // 6. Hardware Sensors (only when hwmon/thermal nodes exist)
    if has_hardware_sensors(probe) {
        let has_sensors = probe.command_exists("sensors");
        deps.push(Dependency {
            name: "Lm-Sensors".to_string(),
            command: "sensors".to_string(),
            installed: has_sensors,
            optional: true,
            install_hint: if !has_sensors {
                Some(build_install_hint("Lm-Sensors", pm, "Install lm-sensors"))
            } else {
                None
            },
        });
    }

    // 7. Network Tools (Critical)
    let has_net = probe.command_exists("ss") || probe.command_exists("netstat");
    deps.push(Dependency {
        name: "Network Tools".to_string(),
        command: "ss/netstat".to_string(),
        installed: has_net,
        optional: false,
        install_hint: if !has_net {
            Some(build_install_hint(
                "Network Tools",
                pm,
                "Install iproute2 or net-tools",
            ))
        } else {
            None
        },
    });

    // 8. Vendor-specific GPU Tools (Optional)
    if gpus.nvidia {
        let has_nvidia = probe.command_exists("nvidia-smi");
        deps.push(Dependency {
            name: "NVIDIA SMI".to_string(),
            command: "nvidia-smi".to_string(),
            installed: has_nvidia,
            optional: true,
            install_hint: if !has_nvidia {
                Some(build_install_hint(
                    "NVIDIA SMI",
                    pm,
                    "Install NVIDIA drivers/utils",
                ))
            } else {
                None
            },
        });
    }

    if gpus.intel {
        let has_intel = probe.command_exists("intel_gpu_top");
        deps.push(Dependency {
            name: "Intel GPU Tools".to_string(),
            command: "intel_gpu_top".to_string(),
            installed: has_intel,
            optional: true,
            install_hint: if !has_intel {
                Some(build_install_hint(
                    "Intel GPU Tools",
                    pm,
                    "Install intel-gpu-tools",
                ))
            } else {
                None
            },
        });
    }

    if gpus.amd {
        let has_amd = probe.command_exists("rocm-smi");
        deps.push(Dependency {
            name: "ROCm SMI (AMD)".to_string(),
            command: "rocm-smi".to_string(),
            installed: has_amd,
            optional: true,
            install_hint: if !has_amd {
                Some(build_install_hint(
                    "ROCm SMI (AMD)",
                    pm,
                    "Install rocm-smi or use open-source amdgpu drivers",
                ))
            } else {
                None
            },
        });
    }

    let critical_missing = deps.iter().any(|d| !d.installed && !d.optional);

    DependencyReport {
        dependencies: deps,
        critical_missing,
    }
}

pub async fn check_dependencies() -> impl Responder {
    let report = build_dependency_report(&HostSystemProbe);
    HttpResponse::Ok().json(report)
}

#[derive(Deserialize)]
pub struct InstallReq {
    name: String,
}

pub async fn install_dependency(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    body: web::Json<InstallReq>,
) -> impl Responder {
    if user.require_admin().is_err() {
        audit.log_denied(
            &user,
            "SYSTEM_DEPENDENCY_INSTALL",
            Some(&body.name),
            Some("Requires Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let name = body.name.as_str();
    let probe = HostSystemProbe;
    let os_release = detect_os_release(&probe);
    let Some(pm) = detect_package_manager(&probe, &os_release) else {
        return HttpResponse::InternalServerError().json("No supported package manager found");
    };

    let Some((package_name, cmd_check)) = resolve_package_spec(name, pm) else {
        return HttpResponse::BadRequest().json("Invalid dependency name");
    };

    if command_exists(cmd_check) {
        return HttpResponse::Ok().json(format!("{} is already installed.", name));
    }

    let mut install_cmd = pm.install_args_prefix();
    install_cmd.push(package_name);

    // Execute off the async worker: package managers can run for minutes.
    // Note: This requires the user running WADM to have sudo NOPASSWD or be root.
    let pm_owned = pm.cli_binary().to_string();
    let args_owned: Vec<String> = install_cmd.iter().map(|a| a.to_string()).collect();
    let outcome = web::block(move || run_install(&pm_owned, &args_owned))
        .await
        .unwrap_or_else(|e| InstallOutcome::SpawnFailed(e.to_string()));

    match outcome {
        InstallOutcome::RefreshFailed(err) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_DEPENDENCY_INSTALL",
                Some(name),
                &user.client_ip,
                "FAILED",
                Some(&format!("Package index refresh failed: {}", err)),
            );
            HttpResponse::InternalServerError()
                .json(format!("Package index refresh failed: {}", err))
        }
        InstallOutcome::Finished {
            success: true,
            stdout,
            ..
        } => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_DEPENDENCY_INSTALL",
                Some(name),
                &user.client_ip,
                "SUCCESS",
                Some(&format!("Package: {}", package_name)),
            );
            HttpResponse::Ok().json(format!(
                "Successfully installed {}.\n\nOutput:\n{}",
                name, stdout
            ))
        }
        InstallOutcome::Finished { stdout, stderr, .. } => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_DEPENDENCY_INSTALL",
                Some(name),
                &user.client_ip,
                "FAILED",
                Some(&stderr),
            );
            HttpResponse::InternalServerError().json(format!(
                "Failed to install {}.\n\nError:\n{}\nOutput:\n{}",
                name, stderr, stdout
            ))
        }
        InstallOutcome::SpawnFailed(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "SYSTEM_DEPENDENCY_INSTALL",
                Some(name),
                &user.client_ip,
                "FAILED",
                Some(&e),
            );
            HttpResponse::InternalServerError()
                .json(format!("Failed to execute installation command: {}", e))
        }
    }
}

enum InstallOutcome {
    RefreshFailed(String),
    Finished {
        success: bool,
        stdout: String,
        stderr: String,
    },
    SpawnFailed(String),
}

/// Blocking: refresh the package index when required, then install.
fn run_install(pm: &str, install_args: &[String]) -> InstallOutcome {
    if pm == "apt-get" {
        match privileged_std("apt-get", &["update"]).output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                return InstallOutcome::RefreshFailed(
                    String::from_utf8_lossy(&o.stderr).trim().to_string(),
                )
            }
            Err(e) => return InstallOutcome::RefreshFailed(e.to_string()),
        }
    } else if pm == "apk" {
        match privileged_std("apk", &["update"]).output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                return InstallOutcome::RefreshFailed(
                    String::from_utf8_lossy(&o.stderr).trim().to_string(),
                )
            }
            Err(e) => return InstallOutcome::RefreshFailed(e.to_string()),
        }
    }
    let arg_refs: Vec<&str> = install_args.iter().map(String::as_str).collect();
    match privileged_std(pm, &arg_refs).output() {
        Ok(o) => InstallOutcome::Finished {
            success: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).to_string(),
            stderr: String::from_utf8_lossy(&o.stderr).to_string(),
        },
        Err(e) => InstallOutcome::SpawnFailed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    #[derive(Default)]
    struct MockProbe {
        commands: HashSet<String>,
        paths: HashSet<String>,
        files: HashMap<String, String>,
        dirs: HashMap<String, Vec<String>>,
        active_units: HashSet<String>,
    }

    impl MockProbe {
        fn with_command(mut self, cmd: &str) -> Self {
            self.commands.insert(cmd.to_string());
            self
        }

        fn with_path(mut self, path: &str) -> Self {
            self.paths.insert(path.to_string());
            self
        }

        fn with_file(mut self, path: &str, content: &str) -> Self {
            self.files.insert(path.to_string(), content.to_string());
            self
        }

        fn with_dir(mut self, path: &str, entries: &[&str]) -> Self {
            self.dirs.insert(
                path.to_string(),
                entries.iter().map(|s| (*s).to_string()).collect(),
            );
            self
        }

        fn with_active_unit(mut self, unit: &str) -> Self {
            self.active_units.insert(unit.to_string());
            self
        }
    }

    impl SystemProbe for MockProbe {
        fn command_exists(&self, cmd: &str) -> bool {
            self.commands.contains(cmd)
        }

        fn path_exists(&self, path: &str) -> bool {
            self.paths.contains(path) || self.files.contains_key(path)
        }

        fn read_to_string(&self, path: &str) -> Option<String> {
            self.files.get(path).cloned()
        }

        fn list_dir(&self, path: &str) -> Vec<String> {
            self.dirs.get(path).cloned().unwrap_or_default()
        }

        fn is_systemd_unit_active(&self, unit: &str) -> bool {
            self.active_units.contains(unit)
        }
    }

    fn find_dep<'a>(report: &'a DependencyReport, name: &str) -> Option<&'a Dependency> {
        report.dependencies.iter().find(|d| d.name == name)
    }

    #[test]
    fn test_amd_only_arch_pacman() {
        let probe = MockProbe::default()
            .with_file("/etc/os-release", "ID=arch\nNAME=\"Arch Linux\"\n")
            .with_command("pacman")
            .with_command("lspci")
            .with_command("ss")
            .with_dir("/sys/bus/pci/devices", &["0000:03:00.0"])
            .with_file("/sys/bus/pci/devices/0000:03:00.0/class", "0x030000\n")
            .with_file("/sys/bus/pci/devices/0000:03:00.0/vendor", "0x1002\n")
            .with_dir("/sys/block", &["nvme0n1", "loop0"])
            .with_dir("/sys/class/hwmon", &["hwmon0"])
            .with_active_unit("firewalld");

        let report = build_dependency_report(&probe);
        assert!(!report.critical_missing);

        assert_eq!(
            find_dep(&report, "Package Manager").unwrap().command,
            "pacman"
        );
        assert!(find_dep(&report, "PCI Utilities").unwrap().installed);
        assert_eq!(
            find_dep(&report, "S.M.A.R.T. Tools")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("sudo pacman -S smartmontools")
        );
        assert_eq!(
            find_dep(&report, "Lm-Sensors")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("sudo pacman -S lm_sensors")
        );
        assert_eq!(
            find_dep(&report, "Firewalld")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("sudo pacman -S firewalld")
        );
        assert!(find_dep(&report, "UFW Firewall").is_none());

        assert!(find_dep(&report, "ROCm SMI (AMD)").is_some());
        assert_eq!(
            find_dep(&report, "ROCm SMI (AMD)")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("sudo pacman -S rocm-smi-lib")
        );
        assert!(find_dep(&report, "NVIDIA SMI").is_none());
        assert!(find_dep(&report, "Intel GPU Tools").is_none());
    }

    #[test]
    fn test_nvidia_and_intel_ubuntu_apt() {
        let probe = MockProbe::default()
            .with_file("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n")
            .with_command("apt-get")
            .with_command("ss")
            .with_dir("/sys/bus/pci/devices", &["0000:00:02.0", "0000:01:00.0"])
            .with_file("/sys/bus/pci/devices/0000:00:02.0/class", "0x030000\n")
            .with_file("/sys/bus/pci/devices/0000:00:02.0/vendor", "0x8086\n")
            .with_file("/sys/bus/pci/devices/0000:01:00.0/class", "0x030200\n")
            .with_file("/sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n")
            .with_dir("/sys/block", &["sda"])
            .with_dir("/sys/class/thermal", &["thermal_zone0"]);

        let report = build_dependency_report(&probe);
        // lspci is missing and optional == false -> critical_missing should be true
        assert!(report.critical_missing);
        assert_eq!(
            find_dep(&report, "PCI Utilities")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("sudo apt install pciutils")
        );
        assert_eq!(
            find_dep(&report, "Docker").unwrap().install_hint.as_deref(),
            Some("sudo apt install docker.io")
        );
        assert_eq!(
            find_dep(&report, "NVIDIA SMI")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("sudo apt install nvidia-utils-535")
        );
        assert_eq!(
            find_dep(&report, "Intel GPU Tools")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("sudo apt install intel-gpu-tools")
        );
        assert!(find_dep(&report, "ROCm SMI (AMD)").is_none());
    }

    #[test]
    fn test_headless_no_gpu_container_apk() {
        let probe = MockProbe::default()
            .with_file("/etc/os-release", "ID=alpine\n")
            .with_command("apk")
            .with_command("ss")
            .with_path("/var/run/docker.sock")
            .with_dir("/sys/block", &["loop0", "zram0", "vda"]);

        let report = build_dependency_report(&probe);
        assert!(!report.critical_missing);
        assert_eq!(find_dep(&report, "Package Manager").unwrap().command, "apk");
        assert!(find_dep(&report, "PCI Utilities").is_none());
        assert!(find_dep(&report, "S.M.A.R.T. Tools").is_none());
        assert!(find_dep(&report, "Lm-Sensors").is_none());
        assert!(find_dep(&report, "NVIDIA SMI").is_none());
        assert!(find_dep(&report, "Intel GPU Tools").is_none());
        assert!(find_dep(&report, "ROCm SMI (AMD)").is_none());

        let docker = find_dep(&report, "Docker").unwrap();
        assert!(docker.installed);
        assert_eq!(docker.install_hint, None);

        let ufw = find_dep(&report, "UFW Firewall").unwrap();
        assert!(!ufw.installed);
        assert_eq!(ufw.install_hint.as_deref(), Some("apk add ufw"));
    }

    #[test]
    fn test_drm_fallback_gpu_detection() {
        let probe = MockProbe::default()
            .with_file("/etc/os-release", "ID=fedora\n")
            .with_command("dnf")
            .with_command("ss")
            .with_dir("/sys/class/drm", &["card0", "card0-HDMI-A-1", "renderD128"])
            .with_file("/sys/class/drm/card0/device/vendor", "0x8086\n");

        let report = build_dependency_report(&probe);
        assert!(!report.critical_missing);
        assert!(find_dep(&report, "PCI Utilities").is_none());
        assert_eq!(
            find_dep(&report, "Intel GPU Tools")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("sudo dnf install igt-gpu-tools")
        );
    }

    #[test]
    fn test_nftables_and_podman_detection() {
        let probe = MockProbe::default()
            .with_file(
                "/etc/os-release",
                "ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n",
            )
            .with_command("zypper")
            .with_command("ss")
            .with_command("nft")
            .with_command("podman");

        let report = build_dependency_report(&probe);
        assert!(!report.critical_missing);
        assert!(find_dep(&report, "nftables").unwrap().installed);
        assert!(find_dep(&report, "UFW Firewall").is_none());
        assert!(find_dep(&report, "Podman").unwrap().installed);
        assert!(find_dep(&report, "Docker").is_none());
    }

    #[test]
    fn test_no_package_manager_critical_missing() {
        let probe = MockProbe::default();
        let report = build_dependency_report(&probe);
        assert!(report.critical_missing);
        assert!(!find_dep(&report, "Package Manager").unwrap().installed);
        assert!(!find_dep(&report, "Network Tools").unwrap().installed);
        assert_eq!(
            find_dep(&report, "Network Tools")
                .unwrap()
                .install_hint
                .as_deref(),
            Some("Install iproute2 or net-tools")
        );
    }

    #[test]
    fn test_resolve_package_spec_all_distros() {
        assert_eq!(
            resolve_package_spec("Lm-Sensors", PackageManager::Apt),
            Some(("lm-sensors", "sensors"))
        );
        assert_eq!(
            resolve_package_spec("Lm-Sensors", PackageManager::Dnf),
            Some(("lm_sensors", "sensors"))
        );
        assert_eq!(
            resolve_package_spec("Lm-Sensors", PackageManager::Pacman),
            Some(("lm_sensors", "sensors"))
        );
        assert_eq!(
            resolve_package_spec("Lm-Sensors", PackageManager::Zypper),
            Some(("sensors", "sensors"))
        );
        assert_eq!(
            resolve_package_spec("Lm-Sensors", PackageManager::Apk),
            Some(("lm-sensors", "sensors"))
        );
        assert_eq!(
            resolve_package_spec("Network Tools", PackageManager::Dnf),
            Some(("iproute", "ss"))
        );
        assert_eq!(
            resolve_package_spec("Network Tools", PackageManager::Zypper),
            Some(("iproute2", "ss"))
        );
        assert_eq!(
            resolve_package_spec("Docker", PackageManager::Apt),
            Some(("docker.io", "docker"))
        );
        assert_eq!(
            resolve_package_spec("Docker", PackageManager::Dnf),
            Some(("docker", "docker"))
        );
        assert_eq!(
            resolve_package_spec("Unknown Tool", PackageManager::Apt),
            None
        );
    }
}
