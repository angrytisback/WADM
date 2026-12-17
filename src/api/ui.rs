//! Per-user UI layout preferences (sidebar order, pins, hidden items, dashboard widgets).
//!
//! Preferences are keyed by the authenticated identity and stored in `wadm.db`. Any
//! authenticated role may read and write *its own* layout; nothing here grants access to
//! another user's row. Payloads are validated and size-bounded before they touch the disk.

use actix_web::{web, HttpResponse, Responder};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Maximum size of the serialized layout JSON accepted and stored.
pub const MAX_LAYOUT_BYTES: usize = 32 * 1024;
/// Maximum length of an identifier (nav item, group, widget).
const MAX_ID_LEN: usize = 64;
/// Maximum number of entries in any single list.
const MAX_LIST_LEN: usize = 128;
/// Maximum length of the identity key stored in the database.
const MAX_USER_KEY_LEN: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum UiPreferencesError {
    TooLarge,
    Invalid(String),
    Storage(String),
}

impl std::fmt::Display for UiPreferencesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(f, "layout payload exceeds {MAX_LAYOUT_BYTES} bytes"),
            Self::Invalid(msg) => write!(f, "invalid layout: {msg}"),
            Self::Storage(msg) => write!(f, "storage error: {msg}"),
        }
    }
}

impl std::error::Error for UiPreferencesError {}

impl From<rusqlite::Error> for UiPreferencesError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct SidebarGroupLayout {
    pub id: String,
    #[serde(default)]
    pub items: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct UiLayoutPreferences {
    #[serde(default)]
    pub sidebar_order: Vec<String>,
    #[serde(default)]
    pub sidebar_groups: Vec<SidebarGroupLayout>,
    #[serde(default)]
    pub pinned_ids: Vec<String>,
    #[serde(default)]
    pub hidden_nav_ids: Vec<String>,
    #[serde(default)]
    pub dashboard_widgets: Vec<String>,
    #[serde(default)]
    pub hidden_widget_ids: Vec<String>,
}

fn validate_id(id: &str) -> Result<(), UiPreferencesError> {
    let ok = !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':' || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(UiPreferencesError::Invalid(format!(
            "identifier must be 1-{MAX_ID_LEN} chars of [A-Za-z0-9_:.-]"
        )))
    }
}

fn validate_list(name: &str, list: &[String]) -> Result<(), UiPreferencesError> {
    if list.len() > MAX_LIST_LEN {
        return Err(UiPreferencesError::Invalid(format!(
            "{name} has more than {MAX_LIST_LEN} entries"
        )));
    }
    let mut seen = HashSet::with_capacity(list.len());
    for id in list {
        validate_id(id)?;
        if !seen.insert(id.as_str()) {
            return Err(UiPreferencesError::Invalid(format!(
                "{name} contains duplicate entry '{id}'"
            )));
        }
    }
    Ok(())
}

impl UiLayoutPreferences {
    /// Validates identifiers, list sizes and duplicates. Does not check the total byte size;
    /// [`UiPreferencesDatabase::save`] enforces that on the serialized form.
    pub fn validate(&self) -> Result<(), UiPreferencesError> {
        validate_list("sidebar_order", &self.sidebar_order)?;
        validate_list("pinned_ids", &self.pinned_ids)?;
        validate_list("hidden_nav_ids", &self.hidden_nav_ids)?;
        validate_list("dashboard_widgets", &self.dashboard_widgets)?;
        validate_list("hidden_widget_ids", &self.hidden_widget_ids)?;
        if self.sidebar_groups.len() > MAX_LIST_LEN {
            return Err(UiPreferencesError::Invalid(format!(
                "sidebar_groups has more than {MAX_LIST_LEN} entries"
            )));
        }
        let mut group_ids = HashSet::new();
        for group in &self.sidebar_groups {
            validate_id(&group.id)?;
            if !group_ids.insert(group.id.as_str()) {
                return Err(UiPreferencesError::Invalid(format!(
                    "sidebar_groups contains duplicate group '{}'",
                    group.id
                )));
            }
            validate_list("sidebar_groups.items", &group.items)?;
        }
        Ok(())
    }
}

pub struct UiPreferencesDatabase {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ui_preferences (
    user_key TEXT PRIMARY KEY,
    layout_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);";

impl UiPreferencesDatabase {
    pub fn new(path: PathBuf) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             {SCHEMA}"
        ))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    #[cfg(test)]
    pub fn new_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn check_key(user_key: &str) -> Result<(), UiPreferencesError> {
        if user_key.is_empty() || user_key.len() > MAX_USER_KEY_LEN {
            return Err(UiPreferencesError::Invalid("invalid user identity".into()));
        }
        Ok(())
    }

    /// Returns the stored layout for `user_key`, or `None` when never customized.
    /// A row that no longer parses is treated as absent (the client falls back to defaults).
    pub fn load(&self, user_key: &str) -> Result<Option<UiLayoutPreferences>, UiPreferencesError> {
        Self::check_key(user_key)?;
        let conn = self.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT layout_json FROM ui_preferences WHERE user_key = ?1",
                params![user_key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|json| serde_json::from_str(&json).ok()))
    }

    pub fn save(
        &self,
        user_key: &str,
        layout: &UiLayoutPreferences,
    ) -> Result<(), UiPreferencesError> {
        Self::check_key(user_key)?;
        layout.validate()?;
        let json = serde_json::to_string(layout)
            .map_err(|e| UiPreferencesError::Invalid(e.to_string()))?;
        if json.len() > MAX_LAYOUT_BYTES {
            return Err(UiPreferencesError::TooLarge);
        }
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self.lock();
        conn.execute(
            "INSERT INTO ui_preferences (user_key, layout_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(user_key) DO UPDATE SET
                 layout_json = excluded.layout_json,
                 updated_at = excluded.updated_at",
            params![user_key, json, now],
        )?;
        Ok(())
    }

    /// Removes the stored layout. Returns whether a row existed.
    pub fn delete(&self, user_key: &str) -> Result<bool, UiPreferencesError> {
        Self::check_key(user_key)?;
        let conn = self.lock();
        let n = conn.execute(
            "DELETE FROM ui_preferences WHERE user_key = ?1",
            params![user_key],
        )?;
        Ok(n > 0)
    }
}

fn error_response(err: &UiPreferencesError) -> HttpResponse {
    match err {
        UiPreferencesError::TooLarge => {
            HttpResponse::PayloadTooLarge().json(serde_json::json!({ "error": err.to_string() }))
        }
        UiPreferencesError::Invalid(_) => {
            HttpResponse::BadRequest().json(serde_json::json!({ "error": err.to_string() }))
        }
        UiPreferencesError::Storage(msg) => {
            log::error!("ui preferences storage failure: {msg}");
            HttpResponse::InternalServerError()
                .json(serde_json::json!({ "error": "Failed to access UI preferences" }))
        }
    }
}

/// Offloads the blocking SQLite call so the actix worker thread is not stalled.
async fn run_db<T, F>(
    db: &web::Data<Arc<UiPreferencesDatabase>>,
    f: F,
) -> Result<T, UiPreferencesError>
where
    T: Send + 'static,
    F: FnOnce(&UiPreferencesDatabase) -> Result<T, UiPreferencesError> + Send + 'static,
{
    let db = db.get_ref().clone();
    web::block(move || f(&db))
        .await
        .map_err(|e| UiPreferencesError::Storage(e.to_string()))?
}

pub async fn get_preferences(
    user: crate::auth::AuthenticatedUser,
    db: web::Data<Arc<UiPreferencesDatabase>>,
) -> impl Responder {
    let key = user.username.clone();
    match run_db(&db, move |d| d.load(&key)).await {
        Ok(layout) => HttpResponse::Ok().json(serde_json::json!({ "layout": layout })),
        Err(e) => error_response(&e),
    }
}

pub async fn put_preferences(
    user: crate::auth::AuthenticatedUser,
    db: web::Data<Arc<UiPreferencesDatabase>>,
    body: web::Json<UiLayoutPreferences>,
) -> impl Responder {
    let key = user.username.clone();
    let layout = body.into_inner();
    let saved = layout.clone();
    match run_db(&db, move |d| d.save(&key, &layout)).await {
        Ok(()) => HttpResponse::Ok().json(serde_json::json!({ "layout": saved })),
        Err(e) => error_response(&e),
    }
}

pub async fn delete_preferences(
    user: crate::auth::AuthenticatedUser,
    db: web::Data<Arc<UiPreferencesDatabase>>,
) -> impl Responder {
    let key = user.username.clone();
    match run_db(&db, move |d| d.delete(&key)).await {
        Ok(_) => HttpResponse::Ok().json(serde_json::json!({ "layout": serde_json::Value::Null })),
        Err(e) => error_response(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> UiLayoutPreferences {
        UiLayoutPreferences {
            sidebar_order: vec!["dashboard".into(), "docker".into(), "plugin-abc".into()],
            sidebar_groups: vec![SidebarGroupLayout {
                id: "main".into(),
                items: vec!["dashboard".into()],
            }],
            pinned_ids: vec!["docker".into()],
            hidden_nav_ids: vec!["firewall".into()],
            dashboard_widgets: vec!["system-load".into(), "docker-containers".into()],
            hidden_widget_ids: vec!["package-updates".into()],
        }
    }

    #[test]
    fn round_trip_save_load_delete() {
        let db = UiPreferencesDatabase::new_in_memory().unwrap();
        assert_eq!(db.load("alice").unwrap(), None);
        db.save("alice", &sample()).unwrap();
        assert_eq!(db.load("alice").unwrap(), Some(sample()));

        let mut changed = sample();
        changed.pinned_ids.clear();
        db.save("alice", &changed).unwrap();
        assert_eq!(db.load("alice").unwrap(), Some(changed));

        assert!(db.delete("alice").unwrap());
        assert_eq!(db.load("alice").unwrap(), None);
        assert!(!db.delete("alice").unwrap());
    }

    #[test]
    fn users_are_isolated() {
        let db = UiPreferencesDatabase::new_in_memory().unwrap();
        db.save("alice", &sample()).unwrap();
        assert_eq!(db.load("bob").unwrap(), None);
        db.save("bob", &UiLayoutPreferences::default()).unwrap();
        assert_eq!(db.load("alice").unwrap(), Some(sample()));
        db.delete("bob").unwrap();
        assert_eq!(db.load("alice").unwrap(), Some(sample()));
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let db = UiPreferencesDatabase::new_in_memory().unwrap();
        // 128 groups x 128 items x 64 chars is well past 32 KB yet within per-list limits.
        let big_id = "a".repeat(MAX_ID_LEN);
        let groups = (0..MAX_LIST_LEN)
            .map(|g| SidebarGroupLayout {
                id: format!("g{g}"),
                items: (0..MAX_LIST_LEN)
                    .map(|i| format!("{}{i}", &big_id[..MAX_ID_LEN - 4]))
                    .collect(),
            })
            .collect();
        let layout = UiLayoutPreferences {
            sidebar_groups: groups,
            ..Default::default()
        };
        assert_eq!(db.save("alice", &layout), Err(UiPreferencesError::TooLarge));
        assert_eq!(db.load("alice").unwrap(), None);
    }

    #[test]
    fn rejects_unsafe_or_duplicate_ids() {
        let db = UiPreferencesDatabase::new_in_memory().unwrap();
        for bad in [
            "",
            "has space",
            "a/b",
            "<script>",
            "x'; DROP",
            &"a".repeat(65),
        ] {
            let layout = UiLayoutPreferences {
                pinned_ids: vec![bad.to_string()],
                ..Default::default()
            };
            assert!(
                matches!(
                    db.save("alice", &layout),
                    Err(UiPreferencesError::Invalid(_))
                ),
                "id {bad:?} must be rejected"
            );
        }
        let dup = UiLayoutPreferences {
            sidebar_order: vec!["docker".into(), "docker".into()],
            ..Default::default()
        };
        assert!(matches!(
            db.save("alice", &dup),
            Err(UiPreferencesError::Invalid(_))
        ));
        let too_many = UiLayoutPreferences {
            hidden_nav_ids: (0..=MAX_LIST_LEN).map(|i| format!("n{i}")).collect(),
            ..Default::default()
        };
        assert!(matches!(
            db.save("alice", &too_many),
            Err(UiPreferencesError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_bad_user_key() {
        let db = UiPreferencesDatabase::new_in_memory().unwrap();
        assert!(db.save("", &sample()).is_err());
        assert!(db.load(&"u".repeat(MAX_USER_KEY_LEN + 1)).is_err());
    }

    #[test]
    fn unknown_fields_are_rejected_by_the_dto() {
        let parsed: Result<UiLayoutPreferences, _> =
            serde_json::from_str(r#"{"pinned_ids":[],"evil":1}"#);
        assert!(parsed.is_err());
    }
}
