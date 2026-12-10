use super::cmd::{command_exists, privileged_spec};
use super::error::AppError;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::process::Command as TokioCommand;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageUpdate {
    pub name: String,
    pub version: String,
    pub status: String,
}

pub fn is_valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

#[async_trait]
pub trait PackageManagerDriver: Send + Sync {
    fn name(&self) -> &'static str;
    async fn check_updates(&self) -> Result<Vec<PackageUpdate>, AppError>;
    async fn list_installed(&self) -> Result<Vec<PackageUpdate>, AppError>;
    fn build_upgrade_command(&self) -> (String, Vec<String>);
    fn build_upgrade_single_command(&self, pkg: &str) -> (String, Vec<String>);
    fn build_install_command(&self, pkg: &str) -> (String, Vec<String>);
    /// Command that refreshes the package index before an install (e.g. `apt-get update`).
    /// `None` for managers whose install command already syncs metadata.
    fn build_refresh_command(&self) -> Option<(String, Vec<String>)> {
        None
    }
    fn build_remove_command(&self, pkg: &str, purge: bool) -> (String, Vec<String>);
    async fn remove_dry_run(&self, pkg: &str) -> Result<String, AppError>;
    fn is_available(&self) -> bool;
}

async fn run_tokio(program: &str, args: &[&str]) -> Result<std::process::Output, AppError> {
    TokioCommand::new(program)
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::ExecutionFailed(e.to_string()))
}

// ============================================================================
// Apt Driver (Debian / Ubuntu)
// ============================================================================

pub struct AptDriver;

pub fn parse_apt_updates(stdout: &str) -> Vec<PackageUpdate> {
    stdout
        .lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].split('/').next().unwrap_or(parts[0]).to_string();
                let version = parts[1].to_string();
                Some(PackageUpdate {
                    name,
                    version,
                    status: "upgradable".to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

#[async_trait]
impl PackageManagerDriver for AptDriver {
    fn name(&self) -> &'static str {
        "apt"
    }

    fn is_available(&self) -> bool {
        command_exists("apt-get")
    }

    async fn check_updates(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("apt", &["list", "--upgradable"]).await?;
        if !output.status.success() {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }
        Ok(parse_apt_updates(&String::from_utf8_lossy(&output.stdout)))
    }

    async fn list_installed(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("dpkg-query", &["-W", "-f=${binary:Package} ${Version}\n"]).await?;
        if !output.status.success() {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let packages = stdout
            .lines()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    Some(PackageUpdate {
                        name: parts[0].to_string(),
                        version: parts[1].to_string(),
                        status: "installed".to_string(),
                    })
                } else {
                    None
                }
            })
            .collect();

        Ok(packages)
    }

    fn build_upgrade_command(&self) -> (String, Vec<String>) {
        privileged_spec("apt-get", &["upgrade", "-y"])
    }

    fn build_upgrade_single_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("apt-get", &["install", "-y", "--only-upgrade", pkg])
    }

    fn build_refresh_command(&self) -> Option<(String, Vec<String>)> {
        Some(privileged_spec("apt-get", &["update"]))
    }

    fn build_install_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("apt-get", &["install", "-y", pkg])
    }

    fn build_remove_command(&self, pkg: &str, purge: bool) -> (String, Vec<String>) {
        let action = if purge { "purge" } else { "remove" };
        privileged_spec("apt-get", &[action, "-y", pkg])
    }

    async fn remove_dry_run(&self, pkg: &str) -> Result<String, AppError> {
        if !is_valid_package_name(pkg) {
            return Err(AppError::InvalidInput("Invalid package name".to_string()));
        }
        let (cmd, args) = privileged_spec("apt-get", &["remove", "-s", pkg]);
        let output = TokioCommand::new(cmd)
            .args(&args)
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?;

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

// ============================================================================
// Dnf Driver (Fedora / RHEL / CentOS)
// ============================================================================

pub struct DnfDriver;

#[async_trait]
impl PackageManagerDriver for DnfDriver {
    fn name(&self) -> &'static str {
        "dnf"
    }

    fn is_available(&self) -> bool {
        command_exists("dnf")
    }

    async fn check_updates(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("dnf", &["check-update"]).await?;

        let code = output.status.code();
        if code == Some(0) {
            return Ok(Vec::new());
        } else if code != Some(100) {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let packages = stdout
            .lines()
            .filter(|l| {
                !l.is_empty()
                    && !l.starts_with("Last metadata expiration check")
                    && !l.starts_with("Obsoleting Packages")
            })
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    Some(PackageUpdate {
                        name: parts[0].to_string(),
                        version: parts[1].to_string(),
                        status: "upgradable".to_string(),
                    })
                } else {
                    None
                }
            })
            .collect();

        Ok(packages)
    }

    async fn list_installed(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("dnf", &["list", "installed", "-q"]).await?;
        if !output.status.success() {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let packages = stdout
            .lines()
            .filter(|l| !l.starts_with("Installed Packages"))
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let name = parts[0].split('.').next().unwrap_or(parts[0]).to_string();
                    Some(PackageUpdate {
                        name,
                        version: parts[1].to_string(),
                        status: "installed".to_string(),
                    })
                } else {
                    None
                }
            })
            .collect();

        Ok(packages)
    }

    fn build_upgrade_command(&self) -> (String, Vec<String>) {
        privileged_spec("dnf", &["upgrade", "-y"])
    }

    fn build_upgrade_single_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("dnf", &["upgrade", "-y", pkg])
    }

    fn build_install_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("dnf", &["install", "-y", pkg])
    }

    fn build_remove_command(&self, pkg: &str, _purge: bool) -> (String, Vec<String>) {
        privileged_spec("dnf", &["remove", "-y", pkg])
    }

    async fn remove_dry_run(&self, pkg: &str) -> Result<String, AppError> {
        if !is_valid_package_name(pkg) {
            return Err(AppError::InvalidInput("Invalid package name".to_string()));
        }
        let (cmd, args) = privileged_spec("dnf", &["remove", pkg, "--assumeno"]);
        let output = TokioCommand::new(cmd)
            .args(&args)
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?;

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

// ============================================================================
// Pacman Driver (Arch Linux / Manjaro)
// ============================================================================

pub struct PacmanDriver;

#[async_trait]
impl PackageManagerDriver for PacmanDriver {
    fn name(&self) -> &'static str {
        "pacman"
    }

    fn is_available(&self) -> bool {
        command_exists("pacman")
    }

    async fn check_updates(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("pacman", &["-Qu"]).await?;

        if !output.status.success() {
            if output.status.code() == Some(1) {
                return Ok(Vec::new());
            }
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let packages = stdout
            .lines()
            .filter(|l| !l.is_empty())
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if !parts.is_empty() {
                    let version = if parts.len() >= 4 {
                        parts[3].to_string()
                    } else {
                        "latest".to_string()
                    };
                    Some(PackageUpdate {
                        name: parts[0].to_string(),
                        version,
                        status: "upgradable".to_string(),
                    })
                } else {
                    None
                }
            })
            .collect();

        Ok(packages)
    }

    async fn list_installed(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("pacman", &["-Q"]).await?;
        if !output.status.success() {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let packages = stdout
            .lines()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    Some(PackageUpdate {
                        name: parts[0].to_string(),
                        version: parts[1].to_string(),
                        status: "installed".to_string(),
                    })
                } else {
                    None
                }
            })
            .collect();

        Ok(packages)
    }

    fn build_upgrade_command(&self) -> (String, Vec<String>) {
        privileged_spec("pacman", &["-Syu", "--noconfirm"])
    }

    fn build_upgrade_single_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("pacman", &["-S", "--noconfirm", pkg])
    }

    fn build_install_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("pacman", &["-S", "--noconfirm", pkg])
    }

    fn build_remove_command(&self, pkg: &str, _purge: bool) -> (String, Vec<String>) {
        privileged_spec("pacman", &["-Rns", "--noconfirm", pkg])
    }

    async fn remove_dry_run(&self, pkg: &str) -> Result<String, AppError> {
        if !is_valid_package_name(pkg) {
            return Err(AppError::InvalidInput("Invalid package name".to_string()));
        }
        let (cmd, args) = privileged_spec("pacman", &["-Rns", pkg, "-p"]);
        let output = TokioCommand::new(cmd)
            .args(&args)
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?;

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

// ============================================================================
// Zypper Driver (openSUSE / SLES)
// ============================================================================

pub struct ZypperDriver;

pub fn parse_zypper_updates(stdout: &str) -> Vec<PackageUpdate> {
    stdout
        .lines()
        .filter(|l| l.contains('|'))
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            // zypper list-updates columns: S | Repository | Name | Current Version | Available Version | Arch
            if cols.len() >= 5 && cols[0] == "v" && !cols[2].is_empty() {
                Some(PackageUpdate {
                    name: cols[2].to_string(),
                    version: cols[4].to_string(),
                    status: "upgradable".to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

pub fn parse_rpm_installed(stdout: &str) -> Vec<PackageUpdate> {
    stdout
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                Some(PackageUpdate {
                    name: parts[0].to_string(),
                    version: parts[1].to_string(),
                    status: "installed".to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

#[async_trait]
impl PackageManagerDriver for ZypperDriver {
    fn name(&self) -> &'static str {
        "zypper"
    }

    fn is_available(&self) -> bool {
        command_exists("zypper")
    }

    async fn check_updates(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("zypper", &["--non-interactive", "list-updates"]).await?;
        if !output.status.success() {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }
        Ok(parse_zypper_updates(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    async fn list_installed(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("rpm", &["-qa", "--qf", "%{NAME}\t%{VERSION}\n"]).await?;
        if !output.status.success() {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }
        Ok(parse_rpm_installed(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    fn build_upgrade_command(&self) -> (String, Vec<String>) {
        privileged_spec("zypper", &["--non-interactive", "update"])
    }

    fn build_upgrade_single_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("zypper", &["--non-interactive", "update", pkg])
    }

    fn build_install_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("zypper", &["--non-interactive", "install", pkg])
    }

    fn build_remove_command(&self, pkg: &str, purge: bool) -> (String, Vec<String>) {
        if purge {
            privileged_spec(
                "zypper",
                &["--non-interactive", "remove", "--clean-deps", pkg],
            )
        } else {
            privileged_spec("zypper", &["--non-interactive", "remove", pkg])
        }
    }

    async fn remove_dry_run(&self, pkg: &str) -> Result<String, AppError> {
        if !is_valid_package_name(pkg) {
            return Err(AppError::InvalidInput("Invalid package name".to_string()));
        }
        let (cmd, args) =
            privileged_spec("zypper", &["--non-interactive", "remove", "--dry-run", pkg]);
        let output = TokioCommand::new(cmd)
            .args(&args)
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?;

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

// ============================================================================
// Apk Driver (Alpine Linux)
// ============================================================================

pub struct ApkDriver;

pub fn split_apk_name_version(token: &str) -> Option<(String, String)> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Alpine package tokens have form `<name>-<ver>-r<rel>` (or `<name>-<ver>`).
    if let Some((prefix, rel)) = trimmed.rsplit_once('-') {
        if let Some(after_r) = rel.strip_prefix('r') {
            if !after_r.is_empty() && after_r.bytes().all(|b| b.is_ascii_digit()) {
                if let Some((name, ver)) = prefix.rsplit_once('-') {
                    if !name.is_empty() {
                        return Some((name.to_string(), format!("{}-{}", ver, rel)));
                    }
                }
            }
        }
    }
    trimmed
        .rsplit_once('-')
        .filter(|(name, ver)| !name.is_empty() && !ver.is_empty())
        .map(|(n, v)| (n.to_string(), v.to_string()))
}

pub fn parse_apk_updates(stdout: &str) -> Vec<PackageUpdate> {
    stdout
        .lines()
        .filter(|l| l.contains(" < "))
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[1] == "<" {
                let (name, _) = split_apk_name_version(parts[0])?;
                Some(PackageUpdate {
                    name,
                    version: parts[2].to_string(),
                    status: "upgradable".to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

pub fn parse_apk_installed(stdout: &str) -> Vec<PackageUpdate> {
    stdout
        .lines()
        .filter_map(|line| {
            let (name, version) = split_apk_name_version(line)?;
            Some(PackageUpdate {
                name,
                version,
                status: "installed".to_string(),
            })
        })
        .collect()
}

#[async_trait]
impl PackageManagerDriver for ApkDriver {
    fn name(&self) -> &'static str {
        "apk"
    }

    fn is_available(&self) -> bool {
        command_exists("apk")
    }

    async fn check_updates(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("apk", &["version", "-l", "<"]).await?;
        if !output.status.success() {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }
        Ok(parse_apk_updates(&String::from_utf8_lossy(&output.stdout)))
    }

    async fn list_installed(&self) -> Result<Vec<PackageUpdate>, AppError> {
        let output = run_tokio("apk", &["info", "-v"]).await?;
        if !output.status.success() {
            return Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ));
        }
        Ok(parse_apk_installed(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    fn build_refresh_command(&self) -> Option<(String, Vec<String>)> {
        Some(privileged_spec("apk", &["update"]))
    }

    fn build_upgrade_command(&self) -> (String, Vec<String>) {
        privileged_spec("apk", &["upgrade"])
    }

    fn build_upgrade_single_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("apk", &["upgrade", pkg])
    }

    fn build_install_command(&self, pkg: &str) -> (String, Vec<String>) {
        privileged_spec("apk", &["add", pkg])
    }

    fn build_remove_command(&self, pkg: &str, _purge: bool) -> (String, Vec<String>) {
        privileged_spec("apk", &["del", pkg])
    }

    async fn remove_dry_run(&self, pkg: &str) -> Result<String, AppError> {
        if !is_valid_package_name(pkg) {
            return Err(AppError::InvalidInput("Invalid package name".to_string()));
        }
        let (cmd, args) = privileged_spec("apk", &["del", "--simulate", pkg]);
        let output = TokioCommand::new(cmd)
            .args(&args)
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?;

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::cmd::privileged_spec_for;

    #[test]
    fn test_valid_package_names() {
        assert!(is_valid_package_name("nginx"));
        assert!(is_valid_package_name("python3.11"));
        assert!(is_valid_package_name("libssl-dev"));
        assert!(is_valid_package_name("pkg_config"));

        assert!(!is_valid_package_name(""));
        assert!(!is_valid_package_name("-rf"));
        assert!(!is_valid_package_name("nginx; rm -rf /"));
        assert!(!is_valid_package_name("pkg`whoami`"));
    }

    #[test]
    fn test_driver_command_builders() {
        let is_root = crate::drivers::cmd::is_effective_root();
        let expected =
            |prog: &str, args: &[&str]| privileged_spec_for(is_root, !is_root, prog, args);

        let apt = AptDriver;
        assert_eq!(apt.name(), "apt");
        assert_eq!(
            apt.build_upgrade_command(),
            expected("apt-get", &["upgrade", "-y"])
        );
        assert_eq!(
            apt.build_upgrade_single_command("curl"),
            expected("apt-get", &["install", "-y", "--only-upgrade", "curl"])
        );
        assert_eq!(
            apt.build_install_command("curl"),
            expected("apt-get", &["install", "-y", "curl"])
        );
        assert_eq!(
            apt.build_refresh_command().expect("apt refreshes index"),
            expected("apt-get", &["update"])
        );
        assert_eq!(
            apt.build_remove_command("curl", true),
            expected("apt-get", &["purge", "-y", "curl"])
        );

        let pacman = PacmanDriver;
        assert_eq!(pacman.name(), "pacman");
        assert_eq!(
            pacman.build_upgrade_command(),
            expected("pacman", &["-Syu", "--noconfirm"])
        );
        assert_eq!(
            pacman.build_upgrade_single_command("curl"),
            expected("pacman", &["-S", "--noconfirm", "curl"])
        );

        let dnf = DnfDriver;
        assert_eq!(dnf.name(), "dnf");
        assert_eq!(
            dnf.build_upgrade_command(),
            expected("dnf", &["upgrade", "-y"])
        );

        let zypper = ZypperDriver;
        assert_eq!(zypper.name(), "zypper");
        assert_eq!(
            zypper.build_upgrade_command(),
            expected("zypper", &["--non-interactive", "update"])
        );
        assert_eq!(
            zypper.build_remove_command("curl", true),
            expected(
                "zypper",
                &["--non-interactive", "remove", "--clean-deps", "curl"]
            )
        );

        let apk = ApkDriver;
        assert_eq!(apk.name(), "apk");
        assert_eq!(
            apk.build_refresh_command().expect("apk refreshes index"),
            expected("apk", &["update"])
        );
        assert_eq!(
            apk.build_install_command("curl"),
            expected("apk", &["add", "curl"])
        );
    }

    #[test]
    fn test_zypper_and_apk_parsers() {
        let zypper_out = "\
S | Repository | Name      | Current Version | Available Version | Arch
--+------------+-----------+-----------------+-------------------+-------
v | repo-oss   | curl      | 8.0.1-1.1       | 8.6.0-1.1         | x86_64
v | repo-oss   | openssl-3 | 3.1.4-1.1       | 3.1.4-2.1         | x86_64
";
        let z_updates = parse_zypper_updates(zypper_out);
        assert_eq!(z_updates.len(), 2);
        assert_eq!(z_updates[0].name, "curl");
        assert_eq!(z_updates[0].version, "8.6.0-1.1");

        let rpm_out = "bash\t5.2.21\nzypper\t1.14.68\n";
        let z_installed = parse_rpm_installed(rpm_out);
        assert_eq!(z_installed.len(), 2);
        assert_eq!(z_installed[1].name, "zypper");

        let apk_updates_out = "\
Installed:                                Available:
musl-1.2.4-r2                           < 1.2.4-r5
libssl3-3.1.4-r5                        < 3.1.4-r6
";
        let a_updates = parse_apk_updates(apk_updates_out);
        assert_eq!(a_updates.len(), 2);
        assert_eq!(a_updates[0].name, "musl");
        assert_eq!(a_updates[0].version, "1.2.4-r5");

        let apk_inst_out = "py3-pip-23.3.1-r0\nbusybox-1.36.1-r15\n";
        let a_inst = parse_apk_installed(apk_inst_out);
        assert_eq!(a_inst.len(), 2);
        assert_eq!(a_inst[0].name, "py3-pip");
        assert_eq!(a_inst[0].version, "23.3.1-r0");
        assert_eq!(a_inst[1].name, "busybox");
        assert_eq!(a_inst[1].version, "1.36.1-r15");
    }
}
