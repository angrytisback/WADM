use std::path::Path;
use std::process::{Command as StdCommand, Output};
use tokio::process::Command as TokioCommand;

/// Pure-Rust `PATH` executable check (does not rely on external `which`).
pub fn command_exists(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if name.contains('/') {
        return is_executable_file(Path::new(name));
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| is_executable_file(&dir.join(name)))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Extract the effective UID (second numeric column) from `/proc/self/status` text.
pub fn parse_effective_uid(proc_status: &str) -> Option<u32> {
    for line in proc_status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Columns after "Uid:" are: real, effective, saved, fs
            return rest
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u32>().ok());
        }
    }
    None
}

/// Return true if the current process runs with effective UID 0 (`root`).
pub fn is_effective_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_effective_uid(&s))
        .map(|uid| uid == 0)
        .unwrap_or(false)
}

/// Pure helper producing `(program, args)` given explicit `is_root` and `has_sudo` flags.
pub fn privileged_spec_for(
    is_root: bool,
    has_sudo: bool,
    program: &str,
    args: &[&str],
) -> (String, Vec<String>) {
    if is_root || !has_sudo {
        (
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        )
    } else {
        let mut full_args = Vec::with_capacity(args.len() + 2);
        full_args.push("-n".to_string());
        full_args.push(program.to_string());
        full_args.extend(args.iter().map(|s| (*s).to_string()));
        ("sudo".to_string(), full_args)
    }
}

/// Build `(program, args)` for privileged OS commands: runs directly when effective `root`
/// (supports root containers without `sudo`), otherwise wraps with `sudo -n`.
pub fn privileged_spec(program: &str, args: &[&str]) -> (String, Vec<String>) {
    // Keep `-n` `sudo` wrapping for non-root callers so permission errors surface clearly
    // rather than masking why an unprivileged command failed.
    let is_root = is_effective_root();
    privileged_spec_for(is_root, !is_root, program, args)
}

pub fn privileged_std(program: &str, args: &[&str]) -> StdCommand {
    let (bin, full_args) = privileged_spec(program, args);
    let mut cmd = StdCommand::new(bin);
    cmd.args(&full_args);
    cmd
}

pub fn privileged_tokio(program: &str, args: &[&str]) -> TokioCommand {
    let (bin, full_args) = privileged_spec(program, args);
    let mut cmd = TokioCommand::new(bin);
    cmd.args(&full_args);
    cmd
}

/// Execute a read-only CLI directly first so non-root users with read permissions (e.g.
/// `systemctl list-units`, `docker` group members) succeed without `sudo`, falling back to
/// `sudo -n` if the direct invocation fails on a non-root host with `sudo` installed.
pub fn run_read_only_std(program: &str, args: &[&str]) -> std::io::Result<Output> {
    let direct = StdCommand::new(program).args(args).output();
    match direct {
        Ok(ref out) if out.status.success() => direct,
        direct_res => {
            if !is_effective_root() && command_exists("sudo") {
                if let Ok(sudo_out) = StdCommand::new("sudo")
                    .arg("-n")
                    .arg(program)
                    .args(args)
                    .output()
                {
                    if sudo_out.status.success() {
                        return Ok(sudo_out);
                    }
                }
            }
            direct_res
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_command_exists() {
        assert!(command_exists("sh"));
        assert!(!command_exists(""));
        assert!(!command_exists("nonexistent_binary_wadm_xyz_12345"));
    }

    #[test]
    fn test_parse_effective_uid() {
        let sample_user =
            "Name:\twadm\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_effective_uid(sample_user), Some(1000));

        let sample_root = "Uid:\t0\t0\t0\t0\n";
        assert_eq!(parse_effective_uid(sample_root), Some(0));

        assert_eq!(parse_effective_uid("Name:\tfoo\n"), None);
    }

    #[test]
    fn test_privileged_spec_for() {
        assert_eq!(
            privileged_spec_for(true, false, "systemctl", &["restart", "nginx"]),
            (
                "systemctl".to_string(),
                vec!["restart".to_string(), "nginx".to_string()]
            )
        );
        assert_eq!(
            privileged_spec_for(false, true, "systemctl", &["restart", "nginx"]),
            (
                "sudo".to_string(),
                vec![
                    "-n".to_string(),
                    "systemctl".to_string(),
                    "restart".to_string(),
                    "nginx".to_string()
                ]
            )
        );
    }
}
