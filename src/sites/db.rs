//! SQLite store for sites, living in `wadm.db` next to the other panel tables.

use super::{RuntimeKind, Site, SiteError, SiteStatus};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS sites (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL UNIQUE,
    runtime_kind TEXT NOT NULL,
    nginx_version TEXT NOT NULL,
    php_version TEXT,
    local_port INTEGER NOT NULL UNIQUE,
    memory_limit_mb INTEGER NOT NULL,
    cpus REAL NOT NULL,
    ssl_enabled INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    aliases_json TEXT NOT NULL DEFAULT '[]'
);";

const COLUMNS: &str = "id, domain, runtime_kind, nginx_version, php_version, local_port, \
    memory_limit_mb, cpus, ssl_enabled, status, last_error, created_at, updated_at, aliases_json";

pub struct SitesDatabase {
    conn: Mutex<Connection>,
}

fn row_to_site(row: &Row<'_>) -> rusqlite::Result<Site> {
    let kind: String = row.get(2)?;
    let status: String = row.get(9)?;
    let port: i64 = row.get(5)?;
    let mem: i64 = row.get(6)?;
    let bad = |what: &str, v: &str| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("invalid {what} '{v}' in sites table").into(),
        )
    };
    let aliases_raw: String = row.get(13)?;
    let aliases: Vec<String> = serde_json::from_str(&aliases_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            13,
            rusqlite::types::Type::Text,
            format!("invalid aliases_json in sites table: {e}").into(),
        )
    })?;
    Ok(Site {
        id: row.get(0)?,
        domain: row.get(1)?,
        aliases,
        runtime_kind: RuntimeKind::parse(&kind).ok_or_else(|| bad("runtime_kind", &kind))?,
        nginx_version: row.get(3)?,
        php_version: row.get(4)?,
        local_port: u16::try_from(port).map_err(|_| bad("local_port", &port.to_string()))?,
        memory_limit_mb: u32::try_from(mem)
            .map_err(|_| bad("memory_limit_mb", &mem.to_string()))?,
        cpus: row.get::<_, f64>(7)? as f32,
        ssl_enabled: row.get::<_, i64>(8)? != 0,
        status: SiteStatus::parse(&status).ok_or_else(|| bad("status", &status))?,
        last_error: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn map_insert_error(e: rusqlite::Error, site: &Site) -> SiteError {
    if let rusqlite::Error::SqliteFailure(f, msg) = &e {
        if f.code == rusqlite::ErrorCode::ConstraintViolation {
            let msg = msg.as_deref().unwrap_or_default();
            if msg.contains("sites.domain") {
                return SiteError::DuplicateDomain(site.domain.clone());
            }
            if msg.contains("sites.local_port") {
                return SiteError::Storage(format!(
                    "port {} is already assigned to a site",
                    site.local_port
                ));
            }
        }
    }
    SiteError::from(e)
}

impl SitesDatabase {
    pub fn new(path: PathBuf) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             {SCHEMA}"
        ))?;
        Self::ensure_aliases_column(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn ensure_aliases_column(conn: &Connection) -> Result<(), rusqlite::Error> {
        let mut stmt = conn.prepare("PRAGMA table_info(sites)")?;
        let has_aliases = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .any(|name| name == "aliases_json");
        if !has_aliases {
            conn.execute(
                "ALTER TABLE sites ADD COLUMN aliases_json TEXT NOT NULL DEFAULT '[]'",
                [],
            )?;
        }
        Ok(())
    }

    pub fn new_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn insert(&self, site: &Site) -> Result<(), SiteError> {
        let aliases_json = serde_json::to_string(&site.aliases)
            .map_err(|e| SiteError::Storage(format!("serialize site aliases: {e}")))?;
        let conn = self.lock();
        conn.execute(
            &format!(
                "INSERT INTO sites ({COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"
            ),
            params![
                site.id,
                site.domain,
                site.runtime_kind.as_str(),
                site.nginx_version,
                site.php_version,
                i64::from(site.local_port),
                i64::from(site.memory_limit_mb),
                f64::from(site.cpus),
                i64::from(site.ssl_enabled),
                site.status.as_str(),
                site.last_error,
                site.created_at,
                site.updated_at,
                aliases_json,
            ],
        )
        .map_err(|e| map_insert_error(e, site))?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Option<Site>, SiteError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM sites WHERE id = ?1"),
                params![id],
                row_to_site,
            )
            .optional()?)
    }

    pub fn get_by_domain(&self, domain: &str) -> Result<Option<Site>, SiteError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM sites WHERE domain = ?1"),
                params![domain],
                row_to_site,
            )
            .optional()?)
    }

    pub fn get_by_domain_or_alias(&self, domain: &str) -> Result<Option<Site>, SiteError> {
        Ok(self.list()?.into_iter().find(|site| {
            site.domain.eq_ignore_ascii_case(domain)
                || site
                    .aliases
                    .iter()
                    .any(|alias| alias.eq_ignore_ascii_case(domain))
        }))
    }

    pub fn list(&self) -> Result<Vec<Site>, SiteError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM sites ORDER BY created_at, id"
        ))?;
        let sites = stmt
            .query_map([], row_to_site)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(sites)
    }

    pub fn used_ports(&self) -> Result<HashSet<u16>, SiteError> {
        Ok(self.list()?.into_iter().map(|s| s.local_port).collect())
    }

    /// Persists a new runtime target (versions, limits, and aliases) and stamps `updated_at`.
    pub fn update_runtime(&self, target: &Site) -> Result<(), SiteError> {
        let aliases_json = serde_json::to_string(&target.aliases)
            .map_err(|e| SiteError::Storage(format!("serialize site aliases: {e}")))?;
        let conn = self.lock();
        let n = conn.execute(
            "UPDATE sites SET nginx_version = ?2, php_version = ?3, memory_limit_mb = ?4, cpus = ?5,
                 updated_at = ?6, aliases_json = ?7 WHERE id = ?1",
            params![
                target.id,
                target.nginx_version,
                target.php_version,
                i64::from(target.memory_limit_mb),
                f64::from(target.cpus),
                chrono::Utc::now().to_rfc3339(),
                aliases_json,
            ],
        )?;
        if n == 0 {
            return Err(SiteError::NotFound);
        }
        Ok(())
    }

    pub fn set_status(
        &self,
        id: &str,
        status: SiteStatus,
        error: Option<&str>,
    ) -> Result<(), SiteError> {
        let conn = self.lock();
        let n = conn.execute(
            "UPDATE sites SET status = ?2, last_error = ?3, updated_at = ?4 WHERE id = ?1",
            params![id, status.as_str(), error, chrono::Utc::now().to_rfc3339()],
        )?;
        if n == 0 {
            return Err(SiteError::NotFound);
        }
        Ok(())
    }

    pub fn set_ssl_enabled(&self, id: &str, enabled: bool) -> Result<(), SiteError> {
        let conn = self.lock();
        let n = conn.execute(
            "UPDATE sites SET ssl_enabled = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, i64::from(enabled), chrono::Utc::now().to_rfc3339()],
        )?;
        if n == 0 {
            return Err(SiteError::NotFound);
        }
        Ok(())
    }

    pub fn delete(&self, id: &str) -> Result<bool, SiteError> {
        let conn = self.lock();
        Ok(conn.execute("DELETE FROM sites WHERE id = ?1", params![id])? > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sites::new_site_id;

    pub(crate) fn sample(domain: &str, port: u16) -> Site {
        Site {
            id: new_site_id(),
            domain: domain.into(),
            aliases: Vec::new(),
            runtime_kind: RuntimeKind::PhpNginx,
            nginx_version: "1.26".into(),
            php_version: Some("8.3".into()),
            local_port: port,
            memory_limit_mb: 256,
            cpus: 0.5,
            ssl_enabled: false,
            status: SiteStatus::Creating,
            last_error: None,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        }
    }

    #[test]
    fn crud_round_trip() {
        let db = SitesDatabase::new_in_memory().unwrap();
        let s = sample("example.com", 18000);
        db.insert(&s).unwrap();
        assert_eq!(db.get(&s.id).unwrap(), Some(s.clone()));
        assert_eq!(db.get_by_domain("example.com").unwrap(), Some(s.clone()));
        assert_eq!(db.list().unwrap(), vec![s.clone()]);
        assert_eq!(db.used_ports().unwrap(), HashSet::from([18000]));

        let mut target = s.clone();
        target.php_version = Some("8.4".into());
        target.nginx_version = "1.27".into();
        target.memory_limit_mb = 512;
        db.update_runtime(&target).unwrap();
        let got = db.get(&s.id).unwrap().unwrap();
        assert_eq!(
            (
                got.nginx_version.as_str(),
                got.php_version.as_deref(),
                got.memory_limit_mb
            ),
            ("1.27", Some("8.4"), 512)
        );

        db.set_status(&s.id, SiteStatus::Error, Some("boom"))
            .unwrap();
        let got = db.get(&s.id).unwrap().unwrap();
        assert_eq!(
            (got.status, got.last_error.as_deref()),
            (SiteStatus::Error, Some("boom"))
        );
        db.set_status(&s.id, SiteStatus::Running, None).unwrap();
        assert_eq!(db.get(&s.id).unwrap().unwrap().last_error, None);

        db.set_ssl_enabled(&s.id, true).unwrap();
        assert!(db.get(&s.id).unwrap().unwrap().ssl_enabled);

        assert!(db.delete(&s.id).unwrap());
        assert!(!db.delete(&s.id).unwrap());
        assert_eq!(db.get(&s.id).unwrap(), None);
    }

    #[test]
    fn duplicate_domain_is_a_conflict_and_port_reuse_is_rejected() {
        let db = SitesDatabase::new_in_memory().unwrap();
        db.insert(&sample("example.com", 18000)).unwrap();
        assert_eq!(
            db.insert(&sample("example.com", 18001)),
            Err(SiteError::DuplicateDomain("example.com".into()))
        );
        assert!(matches!(
            db.insert(&sample("other.com", 18000)),
            Err(SiteError::Storage(_))
        ));
        assert_eq!(db.list().unwrap().len(), 1);
    }

    #[test]
    fn updates_on_missing_sites_report_not_found() {
        let db = SitesDatabase::new_in_memory().unwrap();
        let s = sample("example.com", 18000);
        assert_eq!(db.update_runtime(&s), Err(SiteError::NotFound));
        assert_eq!(
            db.set_status(&s.id, SiteStatus::Running, None),
            Err(SiteError::NotFound)
        );
        assert_eq!(db.set_ssl_enabled(&s.id, true), Err(SiteError::NotFound));
    }

    #[test]
    fn persists_across_reopen_on_disk() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("wadm.db");
        let s = sample("example.com", 18000);
        SitesDatabase::new(path.clone())
            .unwrap()
            .insert(&s)
            .unwrap();
        assert_eq!(
            SitesDatabase::new(path).unwrap().get(&s.id).unwrap(),
            Some(s)
        );
    }

    #[test]
    fn aliases_round_trip_and_lookup_by_domain_or_alias() {
        let db = SitesDatabase::new_in_memory().unwrap();
        let mut s = sample("example.com", 18000);
        s.aliases = vec!["www.example.com".into(), "shop.example.com".into()];
        db.insert(&s).unwrap();

        assert_eq!(db.get(&s.id).unwrap(), Some(s.clone()));
        assert_eq!(
            db.get_by_domain_or_alias("example.com").unwrap(),
            Some(s.clone())
        );
        assert_eq!(
            db.get_by_domain_or_alias("WWW.example.com").unwrap(),
            Some(s.clone())
        );
        assert_eq!(
            db.get_by_domain_or_alias("shop.example.com").unwrap(),
            Some(s.clone())
        );
        assert_eq!(
            db.get_by_domain_or_alias("other.example.com").unwrap(),
            None
        );

        let mut target = s.clone();
        target.aliases = vec!["blog.example.com".into()];
        db.update_runtime(&target).unwrap();
        assert_eq!(db.get_by_domain_or_alias("www.example.com").unwrap(), None);
        assert_eq!(
            db.get_by_domain_or_alias("blog.example.com").unwrap(),
            Some(db.get(&s.id).unwrap().unwrap())
        );
    }

    #[test]
    fn migrates_legacy_sites_table_without_aliases_column() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("wadm.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE sites (
                    id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL UNIQUE,
                    runtime_kind TEXT NOT NULL,
                    nginx_version TEXT NOT NULL,
                    php_version TEXT,
                    local_port INTEGER NOT NULL UNIQUE,
                    memory_limit_mb INTEGER NOT NULL,
                    cpus REAL NOT NULL,
                    ssl_enabled INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                INSERT INTO sites (id, domain, runtime_kind, nginx_version, php_version, local_port, memory_limit_mb, cpus, ssl_enabled, status, last_error, created_at, updated_at)
                VALUES ('abcdef012345', 'legacy.example.com', 'static', '1.26', NULL, 18000, 256, 0.5, 0, 'running', NULL, 't', 't');",
            )
            .unwrap();
        }
        let db = SitesDatabase::new(path.clone()).unwrap();
        let got = db.get("abcdef012345").unwrap().unwrap();
        assert!(got.aliases.is_empty());
        drop(db);
        // Reopening is idempotent.
        let db2 = SitesDatabase::new(path).unwrap();
        assert_eq!(
            db2.get("abcdef012345").unwrap().unwrap().domain,
            "legacy.example.com"
        );
    }
}
