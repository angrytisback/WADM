use super::cmd::{command_exists, privileged_tokio};
use super::error::AppError;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallStatus {
    pub active: bool,
    pub rules: Vec<String>,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_error: Option<String>,
}

pub fn is_sudo_permission_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("password is required")
        || lower.contains("permission denied")
        || lower.contains("must be root")
        || lower.contains("not allowed to execute")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRuleRequest {
    pub rule: String,
}

pub fn is_safe_ufw_rule(rule: &str) -> bool {
    let r = rule.trim();
    if r.is_empty() || r.len() > 120 {
        return false;
    }
    if !r.chars().all(|c| {
        c.is_ascii_alphanumeric() || c == ' ' || c == '.' || c == '/' || c == ':' || c == '-'
    }) {
        return false;
    }
    let Some(first) = r.split_whitespace().next() else {
        return false;
    };
    const VALID_ACTIONS: [&str; 7] = [
        "allow", "deny", "reject", "limit", "delete", "insert", "route",
    ];
    let is_number = !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit());
    VALID_ACTIONS.iter().any(|a| first.eq_ignore_ascii_case(a)) || is_number
}

fn is_valid_port_number(s: &str) -> bool {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(s.parse::<u32>(), Ok(1..=65535))
}

/// Validates port/range tokens in a UFW rule (e.g. `80/tcp`, `99999/tcp`, `8000:8100/tcp`).
/// Skips IPv4/CIDR (`192.168.1.0/24`) and IPv6 (`2001:db8::1`) tokens.
pub fn validate_ufw_port_tokens(rule: &str) -> Result<(), String> {
    for token in rule.split_whitespace() {
        // IPv4 / CIDR addresses always contain '.'
        if token.contains('.') {
            continue;
        }
        // IPv6 addresses contain at least two ':'
        if token.matches(':').count() > 1 {
            continue;
        }
        let port_part = if let Some((left, proto)) = token.split_once('/') {
            if !matches!(
                proto.to_ascii_lowercase().as_str(),
                "tcp" | "udp" | "any" | "ah" | "esp" | "gre" | "ipv6" | "igmp"
            ) {
                continue;
            }
            left
        } else if token.bytes().all(|b| b.is_ascii_digit() || b == b':') {
            token
        } else {
            continue;
        };

        if let Some((start_str, end_str)) = port_part.split_once(':') {
            if !is_valid_port_number(start_str) || !is_valid_port_number(end_str) {
                return Err("Invalid port range (ports must be between 1 and 65535)".to_string());
            }
            let start: u32 = start_str.parse().unwrap_or(0);
            let end: u32 = end_str.parse().unwrap_or(0);
            if start > end {
                return Err("Invalid port range (start port exceeds end port)".to_string());
            }
        } else if !is_valid_port_number(port_part) {
            return Err("Invalid port number (must be between 1 and 65535)".to_string());
        }
    }
    Ok(())
}

fn classify_ufw_error(stderr: &str) -> AppError {
    let msg = stderr.trim();
    let lower = msg.to_ascii_lowercase();
    let is_invalid_input = lower.contains("error: bad")
        || lower.contains("error: invalid")
        || lower.contains("error: wrong")
        || lower.contains("error: could not find")
        || lower.contains("error: not enough args")
        || lower.contains("error: need 'to' or 'from'")
        || lower.contains("invalid position");
    if is_invalid_input {
        AppError::InvalidInput(if msg.is_empty() {
            "Invalid firewall rule".to_string()
        } else {
            msg.to_string()
        })
    } else {
        AppError::ExecutionFailed(msg.to_string())
    }
}

#[async_trait]
pub trait FirewallDriver: Send + Sync {
    fn backend_name(&self) -> &'static str;
    async fn get_status(&self) -> Result<FirewallStatus, AppError>;
    async fn set_status(&self, enable: bool) -> Result<(), AppError>;
    async fn add_rule(&self, rule: &FirewallRuleRequest) -> Result<(), AppError>;
    async fn delete_rule(&self, rule_id_or_index: &str) -> Result<(), AppError>;
    fn is_installed(&self) -> bool;
}

// ============================================================================
// UFW Driver
// ============================================================================

pub struct UfwDriver;

#[async_trait]
impl FirewallDriver for UfwDriver {
    fn backend_name(&self) -> &'static str {
        "ufw"
    }

    fn is_installed(&self) -> bool {
        command_exists("ufw")
    }

    async fn get_status(&self) -> Result<FirewallStatus, AppError> {
        if !self.is_installed() {
            return Ok(FirewallStatus {
                active: false,
                rules: vec![],
                installed: false,
                permission_error: None,
            });
        }

        let output = privileged_tokio("ufw", &["status", "numbered"])
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(format!("Failed to execute ufw: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let err_msg = if stderr.is_empty() {
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if stdout.is_empty() {
                    format!(
                        "ufw command failed with exit code {:?}",
                        output.status.code()
                    )
                } else {
                    stdout
                }
            } else {
                stderr
            };
            if is_sudo_permission_error(&err_msg) {
                return Ok(FirewallStatus {
                    active: false,
                    rules: vec![],
                    installed: true,
                    permission_error: Some(
                        "Root or passwordless sudo privileges are required to inspect and manage UFW firewall rules."
                            .to_string(),
                    ),
                });
            }
            return Err(AppError::ExecutionFailed(format!(
                "Firewall check error: {}",
                err_msg
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let active = stdout.contains("Status: active");
        let rules: Vec<String> = stdout
            .lines()
            .filter(|line| line.contains('['))
            .map(|line| line.to_string())
            .collect();

        Ok(FirewallStatus {
            active,
            rules,
            installed: true,
            permission_error: None,
        })
    }

    async fn set_status(&self, enable: bool) -> Result<(), AppError> {
        let mut cmd = if enable {
            privileged_tokio("ufw", &["--force", "enable"])
        } else {
            privileged_tokio("ufw", &["disable"])
        };

        let output = cmd
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?;

        if output.status.success() {
            Ok(())
        } else {
            Err(AppError::ExecutionFailed(
                String::from_utf8_lossy(&output.stderr).to_string(),
            ))
        }
    }

    async fn add_rule(&self, req: &FirewallRuleRequest) -> Result<(), AppError> {
        let rule = req.rule.trim();
        if !is_safe_ufw_rule(rule) {
            return Err(AppError::InvalidInput(
                "Invalid firewall rule format".to_string(),
            ));
        }
        if let Err(msg) = validate_ufw_port_tokens(rule) {
            return Err(AppError::InvalidInput(msg));
        }

        let rule_parts: Vec<&str> = rule.split_whitespace().collect();
        let output = privileged_tokio("ufw", &rule_parts)
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?;

        if output.status.success() {
            Ok(())
        } else {
            Err(classify_ufw_error(&String::from_utf8_lossy(&output.stderr)))
        }
    }

    async fn delete_rule(&self, rule_id_or_index: &str) -> Result<(), AppError> {
        let rule = rule_id_or_index.trim();
        if !is_safe_ufw_rule(rule) {
            return Err(AppError::InvalidInput(
                "Invalid firewall rule format".to_string(),
            ));
        }

        let mut args = vec!["--force", "delete"];
        let rule_parts: Vec<&str> = rule.split_whitespace().collect();
        let effective_parts = if rule_parts.first().map(|s| *s == "delete").unwrap_or(false) {
            &rule_parts[1..]
        } else {
            &rule_parts[..]
        };
        args.extend_from_slice(effective_parts);

        let output = privileged_tokio("ufw", &args)
            .output()
            .await
            .map_err(|e| AppError::ExecutionFailed(e.to_string()))?;

        if output.status.success() {
            Ok(())
        } else {
            Err(classify_ufw_error(&String::from_utf8_lossy(&output.stderr)))
        }
    }
}

// ============================================================================
// Nftables Driver (Stub / Future Plugin Support)
// ============================================================================

#[allow(dead_code)]
pub struct NftablesDriver;

#[async_trait]
impl FirewallDriver for NftablesDriver {
    fn backend_name(&self) -> &'static str {
        "nftables"
    }

    fn is_installed(&self) -> bool {
        command_exists("nft")
    }

    async fn get_status(&self) -> Result<FirewallStatus, AppError> {
        let installed = self.is_installed();
        Ok(FirewallStatus {
            active: installed,
            rules: vec![],
            installed,
            permission_error: None,
        })
    }

    async fn set_status(&self, _enable: bool) -> Result<(), AppError> {
        Err(AppError::Unsupported(
            "Nftables driver is experimental/stub in this version".to_string(),
        ))
    }

    async fn add_rule(&self, _rule: &FirewallRuleRequest) -> Result<(), AppError> {
        Err(AppError::Unsupported(
            "Nftables driver is experimental/stub in this version".to_string(),
        ))
    }

    async fn delete_rule(&self, _rule_id_or_index: &str) -> Result<(), AppError> {
        Err(AppError::Unsupported(
            "Nftables driver is experimental/stub in this version".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_ufw_rules() {
        assert!(is_safe_ufw_rule("allow 22/tcp"));
        assert!(is_safe_ufw_rule("deny 80"));
        assert!(is_safe_ufw_rule("allow from 192.168.1.0/24"));
        assert!(is_safe_ufw_rule("delete 1"));
        assert!(is_safe_ufw_rule("1"));
    }

    #[test]
    fn test_invalid_ufw_rules_injection() {
        assert!(!is_safe_ufw_rule(""));
        assert!(!is_safe_ufw_rule("allow 22; rm -rf /"));
        assert!(!is_safe_ufw_rule("allow `whoami`"));
        assert!(!is_safe_ufw_rule("allow $(cat /etc/passwd)"));
        assert!(!is_safe_ufw_rule("allow 22 && reboot"));
        assert!(!is_safe_ufw_rule("malicious_command 22"));
    }

    #[test]
    fn port_number_accepts_only_plain_decimal_in_range() {
        assert!(is_valid_port_number("1"));
        assert!(is_valid_port_number("65535"));
        assert!(!is_valid_port_number(""));
        assert!(!is_valid_port_number("0"));
        assert!(!is_valid_port_number("65536"));
        // `u32::from_str` would accept a leading `+`; the digit guard must reject it.
        assert!(!is_valid_port_number("+80"));
        assert!(!is_valid_port_number("8 0"));
        assert!(!is_valid_port_number("-1"));
    }

    #[test]
    fn port_tokens_reject_each_invalid_endpoint_of_a_range() {
        assert!(validate_ufw_port_tokens("allow 80/tcp").is_ok());
        assert!(validate_ufw_port_tokens("allow 8000:8100/tcp").is_ok());
        // A range whose start and end are equal is valid.
        assert!(validate_ufw_port_tokens("allow 80:80/tcp").is_ok());
        // Only the start invalid.
        assert!(validate_ufw_port_tokens("allow 0:80/tcp").is_err());
        // Only the end invalid.
        assert!(validate_ufw_port_tokens("allow 80:99999/tcp").is_err());
        // Reversed range.
        let reversed = validate_ufw_port_tokens("allow 9000:8000/tcp").unwrap_err();
        assert!(reversed.contains("start port exceeds end port"));
        // Single out-of-range port.
        assert!(validate_ufw_port_tokens("allow 99999/tcp").is_err());
        assert!(validate_ufw_port_tokens("allow +80/tcp").is_err());
    }

    #[test]
    fn port_tokens_skip_addresses_and_non_port_tokens() {
        assert!(validate_ufw_port_tokens("allow from 192.168.1.0/24 to any port 22").is_ok());
        assert!(validate_ufw_port_tokens("allow from 2001:db8::1").is_ok());
        assert!(validate_ufw_port_tokens("allow from 10.0.0.1 proto tcp").is_ok());
    }

    #[test]
    fn ufw_error_classification_matches_each_invalid_input_pattern() {
        for stderr in [
            "ERROR: Bad port '99999'",
            "ERROR: Invalid port",
            "ERROR: Wrong number of arguments",
            "ERROR: Could not find a profile matching 'x'",
            "ERROR: Not enough args",
            "ERROR: Need 'to' or 'from' clause",
            "Invalid position '9'",
        ] {
            assert!(
                matches!(classify_ufw_error(stderr), AppError::InvalidInput(_)),
                "{stderr} must be classified as invalid input"
            );
        }
    }

    #[test]
    fn ufw_error_classification_keeps_other_failures_as_execution_errors() {
        assert!(matches!(
            classify_ufw_error("ERROR: problem running ufw-init"),
            AppError::ExecutionFailed(_)
        ));
        assert!(matches!(
            classify_ufw_error(""),
            AppError::ExecutionFailed(_)
        ));
        // Surrounding whitespace is trimmed and the original message preserved.
        match classify_ufw_error("  ERROR: Bad port  \n") {
            AppError::InvalidInput(m) => assert_eq!(m, "ERROR: Bad port"),
            other => panic!("unexpected classification: {other:?}"),
        }
    }

    #[test]
    fn test_driver_backend_names() {
        let ufw = UfwDriver;
        assert_eq!(ufw.backend_name(), "ufw");

        let nft = NftablesDriver;
        assert_eq!(nft.backend_name(), "nftables");
    }

    #[test]
    fn test_validate_ufw_port_tokens() {
        assert!(validate_ufw_port_tokens("allow 8088/tcp").is_ok());
        assert!(validate_ufw_port_tokens("allow 22").is_ok());
        assert!(validate_ufw_port_tokens("allow 8000:8100/tcp").is_ok());
        assert!(validate_ufw_port_tokens("allow from 192.168.1.0/24 to any port 443").is_ok());
        assert!(validate_ufw_port_tokens("allow from 2001:db8::1").is_ok());

        assert!(validate_ufw_port_tokens("allow 99999/tcp").is_err());
        assert!(validate_ufw_port_tokens("allow 0/tcp").is_err());
        assert!(validate_ufw_port_tokens("allow 70000").is_err());
        assert!(validate_ufw_port_tokens("allow 9000:8000/tcp").is_err());
    }

    #[test]
    fn test_classify_ufw_error_maps_bad_port_to_invalid_input() {
        assert!(matches!(
            classify_ufw_error("ERROR: Bad port\n"),
            AppError::InvalidInput(_)
        ));
        assert!(matches!(
            classify_ufw_error("ERROR: Could not find rule '99'\n"),
            AppError::InvalidInput(_)
        ));
        assert!(matches!(
            classify_ufw_error("sudo: a password is required"),
            AppError::ExecutionFailed(_)
        ));
    }

    #[test]
    fn test_is_sudo_permission_error() {
        assert!(is_sudo_permission_error("sudo: a password is required"));
        assert!(is_sudo_permission_error(
            "ERROR: you need to be root to run this script (must be root)"
        ));
        assert!(is_sudo_permission_error("Permission denied"));
        assert!(is_sudo_permission_error(
            "Sorry, user wadm is not allowed to execute '/usr/sbin/ufw'"
        ));
        assert!(!is_sudo_permission_error("ERROR: Bad port"));
        assert!(!is_sudo_permission_error("ufw failed unexpectedly"));
    }
}
