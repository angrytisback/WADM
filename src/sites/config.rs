//! Operator-editable per-site configuration (PHP settings + extra Nginx rules) and log access.
//!
//! Everything here is pure: validation happens before a single file is written, and the
//! container driver additionally verifies the result with `nginx -t` / `php-fpm -t`.

use serde::{Deserialize, Serialize};

use super::templates::PhpSettings;
use super::SiteError;

/// Upper bound for the custom Nginx snippet.
pub const MAX_CUSTOM_NGINX_BYTES: usize = 16 * 1024;
const MAX_EXECUTION_SECONDS: u32 = 3600;
const MAX_SIZE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Default and maximum number of log lines returned.
pub const DEFAULT_LOG_LINES: usize = 200;
pub const MAX_LOG_LINES: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    pub php: PhpSettings,
    /// Extra directives placed inside the site's `server` block.
    #[serde(default)]
    pub custom_nginx: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Access,
    Error,
    PhpFpm,
}

impl LogKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "access" => Some(Self::Access),
            "error" => Some(Self::Error),
            "php-fpm" => Some(Self::PhpFpm),
            _ => None,
        }
    }

    /// File name inside the site's `logs/` directory.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Access => "access.log",
            Self::Error => "error.log",
            Self::PhpFpm => "php-error.log",
        }
    }
}

fn invalid(msg: impl Into<String>) -> SiteError {
    SiteError::InvalidConfig {
        message: msg.into(),
        line: None,
    }
}

/// `128M`, `2G`, `512K` or plain bytes; returns the size in bytes.
fn parse_size(field: &str, value: &str) -> Result<u64, SiteError> {
    let v = value.trim();
    let (digits, mult) = match v.chars().last() {
        Some('K' | 'k') => (&v[..v.len() - 1], 1024u64),
        Some('M' | 'm') => (&v[..v.len() - 1], 1024 * 1024),
        Some('G' | 'g') => (&v[..v.len() - 1], 1024 * 1024 * 1024),
        _ => (v, 1),
    };
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(format!(
            "{field} must be a size like 128M, 2G or 512K"
        )));
    }
    let bytes = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .filter(|b| (1..=MAX_SIZE_BYTES).contains(b))
        .ok_or_else(|| invalid(format!("{field} must be between 1 byte and 16G")))?;
    Ok(bytes)
}

/// Directives that would let a site snippet pull in other files or load native code.
const FORBIDDEN_DIRECTIVES: [&str; 5] = ["include", "load_module", "perl_", "js_", "lua_"];

/// Brace depth must never go negative or stay open, otherwise a snippet could close the
/// `server` block early and smuggle in a second one. Quotes and `#` comments are skipped.
fn check_braces_and_directives(custom: &str) -> Result<(), SiteError> {
    let mut depth: i32 = 0;
    for (idx, raw) in custom.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let mut quote: Option<char> = None;
        let mut token_start = true;
        let mut word = String::new();
        let flush = |word: &mut String| -> Result<(), SiteError> {
            let w = word.to_ascii_lowercase();
            word.clear();
            if FORBIDDEN_DIRECTIVES.iter().any(|f| {
                if f.ends_with('_') {
                    w.starts_with(f)
                } else {
                    w == *f
                }
            }) {
                return Err(SiteError::InvalidConfig {
                    message: format!("directive '{w}' is not allowed in custom rules"),
                    line: Some(line_no),
                });
            }
            Ok(())
        };
        for c in raw.chars() {
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                }
                continue;
            }
            match c {
                '"' | '\'' => {
                    flush(&mut word)?;
                    quote = Some(c);
                }
                '#' if token_start => break,
                '{' => {
                    flush(&mut word)?;
                    depth += 1;
                }
                '}' => {
                    flush(&mut word)?;
                    depth -= 1;
                    if depth < 0 {
                        return Err(SiteError::InvalidConfig {
                            message: "unbalanced '}' in custom rules".into(),
                            line: Some(line_no),
                        });
                    }
                }
                c if c.is_whitespace() || c == ';' => flush(&mut word)?,
                c => word.push(c),
            }
            token_start = c.is_whitespace() || c == ';' || c == '{' || c == '}';
        }
        flush(&mut word)?;
    }
    if depth != 0 {
        return Err(invalid("unbalanced '{' in custom rules"));
    }
    Ok(())
}

impl SiteConfig {
    pub fn validate(&self) -> Result<(), SiteError> {
        let php = &self.php;
        let memory = parse_size("memory_limit", &php.memory_limit)?;
        let upload = parse_size("upload_max_filesize", &php.upload_max_filesize)?;
        let post = parse_size("post_max_size", &php.post_max_size)?;
        if post < upload {
            return Err(invalid(
                "post_max_size must be at least as large as upload_max_filesize",
            ));
        }
        if memory < 1024 * 1024 {
            return Err(invalid("memory_limit must be at least 1M"));
        }
        if php.max_execution_time > MAX_EXECUTION_SECONDS {
            return Err(invalid(format!(
                "max_execution_time must be at most {MAX_EXECUTION_SECONDS} seconds"
            )));
        }
        if self.custom_nginx.len() > MAX_CUSTOM_NGINX_BYTES {
            return Err(invalid(format!(
                "custom Nginx rules are limited to {} KiB",
                MAX_CUSTOM_NGINX_BYTES / 1024
            )));
        }
        if self
            .custom_nginx
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
        {
            return Err(invalid(
                "custom Nginx rules must not contain control characters",
            ));
        }
        check_braces_and_directives(&self.custom_nginx)
    }

    /// Canonical form: sizes upper-cased and trimmed, snippet trimmed with `\n` newlines.
    pub fn normalized(mut self) -> Self {
        self.php.memory_limit = self.php.memory_limit.trim().to_ascii_uppercase();
        self.php.upload_max_filesize = self.php.upload_max_filesize.trim().to_ascii_uppercase();
        self.php.post_max_size = self.php.post_max_size.trim().to_ascii_uppercase();
        self.custom_nginx = self
            .custom_nginx
            .replace("\r\n", "\n")
            .trim_end()
            .trim_start_matches('\n')
            .to_string();
        self
    }
}

/// Finds `default.conf:<line>` in `nginx -t` output and maps it to a line of the custom
/// snippet. `custom_start` is the 1-based line of the generated file where the snippet begins.
pub fn custom_error_line(output: &[String], custom_start: usize) -> Option<u32> {
    output.iter().find_map(|l| {
        let rest = l.split("default.conf:").nth(1)?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let abs: usize = digits.parse().ok()?;
        abs.checked_sub(custom_start)
            .map(|n| (n + 1) as u32)
            .filter(|n| *n >= 1)
    })
}

/// Last `max_lines` lines of `bytes`, tolerating a cut-off first line and invalid UTF-8.
pub fn tail_lines(bytes: &[u8], max_lines: usize, truncated_front: bool) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    if truncated_front && !lines.is_empty() {
        lines.remove(0);
    }
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(custom: &str) -> SiteConfig {
        SiteConfig {
            php: PhpSettings::default(),
            custom_nginx: custom.into(),
        }
    }

    fn rejected(c: &SiteConfig) -> String {
        c.validate().unwrap_err().to_string()
    }

    #[test]
    fn default_settings_are_valid() {
        assert!(cfg("").validate().is_ok());
        assert!(
            cfg("location /api {\n    proxy_pass http://127.0.0.1:1;\n}\n")
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn rejects_bad_php_values() {
        for bad in ["", "abc", "-1", "12MB", "99999999999G", "0", "1.5G", "1 M"] {
            let mut c = cfg("");
            c.php.memory_limit = bad.into();
            assert!(
                c.validate().is_err(),
                "memory_limit {bad:?} must be rejected"
            );
        }
        let mut c = cfg("");
        c.php.max_execution_time = 99_999;
        assert!(rejected(&c).contains("max_execution_time"));
        let mut c = cfg("");
        c.php.upload_max_filesize = "128M".into();
        c.php.post_max_size = "64M".into();
        assert!(rejected(&c).contains("post_max_size"));
        let mut c = cfg("");
        c.php.memory_limit = "512K".into();
        assert!(rejected(&c).contains("at least 1M"));
    }

    #[test]
    fn accepts_lowercase_units_and_normalizes() {
        let mut c = cfg("\r\nlocation /x { return 204; }\r\n\r\n");
        c.php.memory_limit = " 512m ".into();
        assert!(c.validate().is_ok());
        let n = c.normalized();
        assert_eq!(n.php.memory_limit, "512M");
        assert_eq!(n.custom_nginx, "location /x { return 204; }");
    }

    #[test]
    fn rejects_snippets_that_could_escape_the_server_block() {
        let e = rejected(&cfg("}\nserver {\n listen 81;\n"));
        assert!(e.contains("unbalanced"), "{e}");
        assert!(rejected(&cfg("location / {")).contains("unbalanced"));
        match cfg("location / {}\n}").validate().unwrap_err() {
            SiteError::InvalidConfig { line, .. } => assert_eq!(line, Some(2)),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn braces_inside_quotes_and_comments_do_not_count() {
        assert!(
            cfg("# } stray\nadd_header X-A \"}\";\nlocation / { return 200; }")
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn forbids_include_and_native_module_directives() {
        for bad in [
            "include /etc/passwd;",
            "load_module modules/x.so;",
            "perl_set $x 'sub{}';",
            "js_import main.js;",
            "lua_code_cache off;",
        ] {
            let e = rejected(&cfg(bad));
            assert!(e.contains("not allowed"), "{bad}: {e}");
        }
        // Only whole directive names are blocked.
        assert!(cfg("add_header X-Included yes;").validate().is_ok());
        assert!(cfg("set $include_path 1;").validate().is_ok());
    }

    #[test]
    fn rejects_oversized_or_control_character_snippets() {
        assert!(rejected(&cfg(&"a".repeat(MAX_CUSTOM_NGINX_BYTES + 1))).contains("limited to"));
        assert!(rejected(&cfg("return 204;\0")).contains("control characters"));
    }

    #[test]
    fn maps_nginx_error_lines_into_the_custom_snippet() {
        let out = vec![
            "nginx: [emerg] unknown directive \"foo\" in /etc/nginx/conf.d/default.conf:42".into(),
            "nginx: configuration file /etc/nginx/nginx.conf test failed".into(),
        ];
        assert_eq!(custom_error_line(&out, 40), Some(3));
        // Errors above the snippet are not blamed on it.
        assert_eq!(custom_error_line(&out, 50), None);
        assert_eq!(custom_error_line(&["unrelated".into()], 1), None);
    }

    #[test]
    fn log_kinds_map_to_fixed_file_names() {
        assert_eq!(LogKind::parse("access"), Some(LogKind::Access));
        assert_eq!(
            LogKind::parse("php-fpm").unwrap().file_name(),
            "php-error.log"
        );
        assert_eq!(LogKind::parse("../../etc/passwd"), None);
        assert_eq!(LogKind::parse("syslog"), None);
    }

    #[test]
    fn tail_returns_the_last_lines_and_drops_a_cut_first_line() {
        assert_eq!(tail_lines(b"a\nb\nc\nd\n", 2, false), "c\nd");
        assert_eq!(tail_lines(b"rtial\nb\nc\n", 10, true), "b\nc");
        assert_eq!(tail_lines(b"", 5, false), "");
        assert!(tail_lines(&[0xff, b'\n', b'x'], 5, false).ends_with('x'));
    }
}
