use actix_web::{HttpResponse, Responder};
use chrono::Local;
use log::{Level, Metadata, Record};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

pub struct LogStore {
    pub entries: Mutex<VecDeque<LogEntry>>,
    pub max_entries: usize,
}

impl LogStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(max_entries)),
            max_entries,
        }
    }

    pub fn add_entry(&self, level: String, message: String) {
        if message.is_empty() {
            return;
        }

        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= self.max_entries {
            entries.pop_front();
        }
        entries.push_back(LogEntry {
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            level,
            message,
        });
    }
}

pub struct GlobalLogger {
    pub store: &'static LogStore,
    pub filter: LogFilter,
}

/// Minimal `RUST_LOG`-style filter: `info`, `debug,sqlx=warn`, `wadm::api=trace`.
/// The default level is `info`; `sqlx` is kept at `warn` unless explicitly
/// configured, because its per-statement DEBUG output floods the console.
#[derive(Debug, Clone)]
pub struct LogFilter {
    default: log::LevelFilter,
    targets: Vec<(String, log::LevelFilter)>,
}

impl LogFilter {
    pub fn parse(spec: &str) -> Self {
        let mut default = log::LevelFilter::Info;
        let mut targets: Vec<(String, log::LevelFilter)> = Vec::new();
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            match part.split_once('=') {
                Some((target, level)) => {
                    if let Ok(level) = level.trim().parse::<log::LevelFilter>() {
                        targets.push((target.trim().to_string(), level));
                    }
                }
                None => match part.parse::<log::LevelFilter>() {
                    Ok(level) => default = level,
                    Err(_) => targets.push((part.to_string(), log::LevelFilter::Trace)),
                },
            }
        }
        if !targets.iter().any(|(t, _)| t == "sqlx") {
            targets.push(("sqlx".to_string(), log::LevelFilter::Warn));
        }
        // Most specific (longest) target first.
        targets.sort_by_key(|(t, _)| std::cmp::Reverse(t.len()));
        Self { default, targets }
    }

    pub fn level_for(&self, target: &str) -> log::LevelFilter {
        for (t, level) in &self.targets {
            if target == t
                || (target.len() > t.len()
                    && target.starts_with(t.as_str())
                    && target.as_bytes()[t.len()..].starts_with(b"::"))
            {
                return *level;
            }
        }
        self.default
    }

    pub fn max_level(&self) -> log::LevelFilter {
        self.targets
            .iter()
            .map(|(_, l)| *l)
            .fold(self.default, std::cmp::max)
    }
}

fn humanize_log(msg: &str) -> Option<&str> {
    // Completely ignore automatic HTTP request logs as requested
    if msg.starts_with("REQ|") {
        return None;
    }
    Some(msg)
}

impl log::Log for GlobalLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.filter.level_for(metadata.target())
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            let level = record.level().to_string();
            let raw_message = format!("{}", record.args());

            if let Some(message) = humanize_log(&raw_message) {
                // Always print to console for debugging
                println!(
                    "[{}] {} - {}",
                    Local::now().format("%Y-%m-%d %H:%M:%S"),
                    level,
                    message
                );

                // Only save Info and higher to the UI log store to prevent spam
                if record.metadata().level() <= Level::Info {
                    self.store.add_entry(level, raw_message);
                }
            }
        }
    }

    fn flush(&self) {}
}

pub static LOG_STORE: once_cell::sync::Lazy<LogStore> =
    once_cell::sync::Lazy::new(|| LogStore::new(1000));

pub fn init() {
    let filter = LogFilter::parse(&std::env::var("RUST_LOG").unwrap_or_default());
    let max_level = filter.max_level();
    let logger = GlobalLogger {
        store: &LOG_STORE,
        filter,
    };
    log::set_logger(Box::leak(Box::new(logger)))
        .map(|()| log::set_max_level(max_level))
        .expect("Failed to set logger");
}

pub async fn get_logs(user: crate::auth::AuthenticatedUser) -> impl Responder {
    if user.require_operator().is_err() {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }
    let entries = LOG_STORE.entries.lock().unwrap_or_else(|e| e.into_inner());
    HttpResponse::Ok().json(&*entries)
}

pub async fn clear_logs(
    user: crate::auth::AuthenticatedUser,
    audit: actix_web::web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
) -> impl Responder {
    if user.require_admin().is_err() {
        audit.log_denied(
            &user,
            "SYSTEM_CLEAR_LOGS",
            None,
            Some("Requires Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let mut entries = LOG_STORE.entries.lock().unwrap_or_else(|e| e.into_inner());
    entries.clear();

    audit.log(
        &user.username,
        user.role.as_str(),
        "SYSTEM_CLEAR_LOGS",
        None,
        &user.client_ip,
        "SUCCESS",
        None,
    );

    HttpResponse::Ok().json("Logs cleared")
}

#[cfg(test)]
mod filter_tests {
    use super::LogFilter;
    use log::LevelFilter::*;

    #[test]
    fn defaults_to_info_and_quiets_sqlx() {
        let f = LogFilter::parse("");
        assert_eq!(f.level_for("wadm::api"), Info);
        assert_eq!(f.level_for("sqlx::query"), Warn);
        assert_eq!(f.max_level(), Info);
    }

    #[test]
    fn honours_global_and_target_levels() {
        let f = LogFilter::parse("debug, sqlx=trace, wadm::api=error");
        assert_eq!(f.level_for("hyper"), Debug);
        assert_eq!(f.level_for("sqlx::query"), Trace);
        assert_eq!(f.level_for("wadm::api::auth"), Error);
        assert_eq!(f.level_for("wadm::apiother"), Debug);
        assert_eq!(f.max_level(), Trace);
    }
}
