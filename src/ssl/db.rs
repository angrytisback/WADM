use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

const SSL_CERTIFICATES_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ssl_certificates (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL UNIQUE,
    mode TEXT NOT NULL,
    email TEXT,
    cert_path TEXT NOT NULL,
    key_path TEXT NOT NULL,
    issuer TEXT,
    expires_at INTEGER,
    challenge TEXT NOT NULL DEFAULT 'http-01',
    auto_renew INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainCertificate {
    pub id: String,
    pub domain: String,
    pub mode: String, // "self_signed", "custom_cert", "lets_encrypt"
    pub email: Option<String>,
    pub cert_path: String,
    pub key_path: String,
    pub issuer: Option<String>,
    pub expires_at: Option<i64>,
    #[serde(default = "default_challenge")]
    pub challenge: String,
    #[serde(default = "default_true")]
    pub auto_renew: bool,
    pub created_at: String,
    pub updated_at: String,
}

fn default_true() -> bool {
    true
}

fn row_to_domain_cert(row: &Row<'_>) -> Result<DomainCertificate, rusqlite::Error> {
    let auto_renew_int: i32 = row.get(9)?;
    Ok(DomainCertificate {
        id: row.get(0)?,
        domain: row.get(1)?,
        mode: row.get(2)?,
        email: row.get(3)?,
        cert_path: row.get(4)?,
        key_path: row.get(5)?,
        issuer: row.get(6)?,
        expires_at: row.get(7)?,
        challenge: row.get(8)?,
        auto_renew: auto_renew_int != 0,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SslConfig {
    pub enabled: bool,
    pub mode: String, // "self_signed", "custom_cert", "lets_encrypt"
    pub domain: Option<String>,
    pub email: Option<String>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub auto_renew: bool,
    pub force_https: bool,
    pub https_port: u16,
    pub http_port: u16,
    pub expires_at: Option<i64>,
    pub issuer: Option<String>,
    pub updated_at: String,
    /// "http-01" or "dns-01"; renewal repeats whatever issued the certificate.
    #[serde(default = "default_challenge")]
    pub challenge: String,
}

fn default_challenge() -> String {
    "http-01".to_string()
}

impl Default for SslConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "self_signed".to_string(),
            domain: None,
            email: None,
            cert_path: None,
            key_path: None,
            auto_renew: true,
            force_https: false,
            https_port: 8168,
            http_port: 80,
            expires_at: None,
            issuer: None,
            updated_at: Utc::now().to_rfc3339(),
            challenge: default_challenge(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CertMetaUpdate<'a> {
    pub mode: &'a str,
    pub domain: Option<&'a str>,
    pub email: Option<&'a str>,
    pub cert_path: &'a str,
    pub key_path: &'a str,
    pub issuer: &'a str,
    pub expires_at: Option<i64>,
}

pub struct SslDatabase {
    conn: Mutex<Connection>,
}

impl SslDatabase {
    pub fn new(db_path: PathBuf) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS ssl_config (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 enabled BOOLEAN NOT NULL DEFAULT 0,
                 mode TEXT NOT NULL DEFAULT 'self_signed',
                 domain TEXT,
                 email TEXT,
                 cert_path TEXT,
                 key_path TEXT,
                 auto_renew BOOLEAN NOT NULL DEFAULT 1,
                 force_https BOOLEAN NOT NULL DEFAULT 0,
                 https_port INTEGER NOT NULL DEFAULT 8168,
                 http_port INTEGER NOT NULL DEFAULT 80,
                 expires_at INTEGER,
                 issuer TEXT,
                 updated_at TEXT NOT NULL,
                 challenge TEXT NOT NULL DEFAULT 'http-01'
             );
             INSERT OR IGNORE INTO ssl_config (id, enabled, mode, auto_renew, force_https, https_port, http_port, updated_at)
             VALUES (1, 0, 'self_signed', 1, 0, 8168, 80, datetime('now'));",
        )?;
        conn.execute_batch(SSL_CERTIFICATES_SCHEMA)?;
        Self::migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Databases created before DNS-01 support lack the `challenge` column.
    fn migrate(conn: &Connection) -> Result<(), rusqlite::Error> {
        let has_challenge: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('ssl_config') WHERE name = 'challenge'")?
            .exists([])?;
        if !has_challenge {
            conn.execute(
                "ALTER TABLE ssl_config ADD COLUMN challenge TEXT NOT NULL DEFAULT 'http-01'",
                [],
            )?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn new_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS ssl_config (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 enabled BOOLEAN NOT NULL DEFAULT 0,
                 mode TEXT NOT NULL DEFAULT 'self_signed',
                 domain TEXT,
                 email TEXT,
                 cert_path TEXT,
                 key_path TEXT,
                 auto_renew BOOLEAN NOT NULL DEFAULT 1,
                 force_https BOOLEAN NOT NULL DEFAULT 0,
                 https_port INTEGER NOT NULL DEFAULT 8168,
                 http_port INTEGER NOT NULL DEFAULT 80,
                 expires_at INTEGER,
                 issuer TEXT,
                 updated_at TEXT NOT NULL,
                 challenge TEXT NOT NULL DEFAULT 'http-01'
             );
             INSERT OR IGNORE INTO ssl_config (id, enabled, mode, auto_renew, force_https, https_port, http_port, updated_at)
             VALUES (1, 0, 'self_signed', 1, 0, 8168, 80, datetime('now'));",
        )?;
        conn.execute_batch(SSL_CERTIFICATES_SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn get_config(&self) -> Result<SslConfig, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT enabled, mode, domain, email, cert_path, key_path, auto_renew, force_https,
                    https_port, http_port, expires_at, issuer, updated_at, challenge
             FROM ssl_config WHERE id = 1",
        )?;

        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            let enabled_int: i32 = row.get(0)?;
            let auto_renew_int: i32 = row.get(6)?;
            let force_https_int: i32 = row.get(7)?;
            let https_port: u16 = row.get(8)?;
            let http_port: u16 = row.get(9)?;

            Ok(SslConfig {
                enabled: enabled_int != 0,
                mode: row.get(1)?,
                domain: row.get(2)?,
                email: row.get(3)?,
                cert_path: row.get(4)?,
                key_path: row.get(5)?,
                auto_renew: auto_renew_int != 0,
                force_https: force_https_int != 0,
                https_port,
                http_port,
                expires_at: row.get(10)?,
                issuer: row.get(11)?,
                updated_at: row.get(12)?,
                challenge: row.get(13)?,
            })
        } else {
            Ok(SslConfig::default())
        }
    }

    pub fn update_certificate(&self, update: &CertMetaUpdate<'_>) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE ssl_config SET
                mode = ?1,
                domain = ?2,
                email = ?3,
                cert_path = ?4,
                key_path = ?5,
                issuer = ?6,
                expires_at = ?7,
                updated_at = ?8
             WHERE id = 1",
            params![
                update.mode,
                update.domain,
                update.email,
                update.cert_path,
                update.key_path,
                update.issuer,
                update.expires_at,
                now
            ],
        )?;
        Ok(())
    }

    /// Remembers which challenge issued the current certificate, for renewal.
    pub fn set_challenge(
        &self,
        kind: crate::ssl::AcmeChallengeKind,
    ) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE ssl_config SET challenge = ?1, updated_at = ?2 WHERE id = 1",
            params![kind.as_str(), now],
        )?;
        Ok(())
    }

    pub fn set_enabled(&self, enabled: bool, force_https: bool) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE ssl_config SET
                enabled = ?1,
                force_https = ?2,
                updated_at = ?3
             WHERE id = 1",
            params![
                if enabled { 1 } else { 0 },
                if force_https { 1 } else { 0 },
                now
            ],
        )?;
        Ok(())
    }

    pub fn set_auto_renew(&self, auto_renew: bool) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE ssl_config SET
                auto_renew = ?1,
                updated_at = ?2
             WHERE id = 1",
            params![if auto_renew { 1 } else { 0 }, now],
        )?;
        Ok(())
    }

    pub fn list_certificates(&self) -> Result<Vec<DomainCertificate>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, domain, mode, email, cert_path, key_path, issuer, expires_at,
                    challenge, auto_renew, created_at, updated_at
             FROM ssl_certificates
             ORDER BY domain ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_domain_cert)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_certificate_by_id(
        &self,
        id: &str,
    ) -> Result<Option<DomainCertificate>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT id, domain, mode, email, cert_path, key_path, issuer, expires_at,
                    challenge, auto_renew, created_at, updated_at
             FROM ssl_certificates WHERE id = ?1",
            params![id],
            row_to_domain_cert,
        )
        .optional()
    }

    pub fn get_certificate_by_domain(
        &self,
        domain: &str,
    ) -> Result<Option<DomainCertificate>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT id, domain, mode, email, cert_path, key_path, issuer, expires_at,
                    challenge, auto_renew, created_at, updated_at
             FROM ssl_certificates WHERE lower(domain) = lower(?1)",
            params![domain],
            row_to_domain_cert,
        )
        .optional()
    }

    pub fn upsert_certificate(&self, cert: &DomainCertificate) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO ssl_certificates (
                id, domain, mode, email, cert_path, key_path, issuer, expires_at,
                challenge, auto_renew, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(domain) DO UPDATE SET
                mode = excluded.mode,
                email = excluded.email,
                cert_path = excluded.cert_path,
                key_path = excluded.key_path,
                issuer = excluded.issuer,
                expires_at = excluded.expires_at,
                challenge = excluded.challenge,
                auto_renew = excluded.auto_renew,
                updated_at = excluded.updated_at",
            params![
                cert.id,
                cert.domain,
                cert.mode,
                cert.email,
                cert.cert_path,
                cert.key_path,
                cert.issuer,
                cert.expires_at,
                cert.challenge,
                if cert.auto_renew { 1 } else { 0 },
                cert.created_at,
                cert.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn delete_certificate(
        &self,
        id: &str,
    ) -> Result<Option<DomainCertificate>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let existing = conn
            .query_row(
                "SELECT id, domain, mode, email, cert_path, key_path, issuer, expires_at,
                        challenge, auto_renew, created_at, updated_at
                 FROM ssl_certificates WHERE id = ?1",
                params![id],
                row_to_domain_cert,
            )
            .optional()?;
        if existing.is_some() {
            conn.execute("DELETE FROM ssl_certificates WHERE id = ?1", params![id])?;
        }
        Ok(existing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssl_database_crud() {
        let db = SslDatabase::new_in_memory().unwrap();
        let config = db.get_config().unwrap();
        assert!(!config.enabled);
        assert_eq!(config.mode, "self_signed");
        assert_eq!(config.https_port, 8168);

        db.update_certificate(&CertMetaUpdate {
            mode: "self_signed",
            domain: Some("panel.local"),
            email: None,
            cert_path: "/etc/cert.pem",
            key_path: "/etc/key.pem",
            issuer: "WADM Self-Signed CA",
            expires_at: Some(1893456000),
        })
        .unwrap();

        db.set_enabled(true, true).unwrap();

        let updated = db.get_config().unwrap();
        assert!(updated.enabled);
        assert!(updated.force_https);
        assert_eq!(updated.domain.as_deref(), Some("panel.local"));
        assert_eq!(updated.cert_path.as_deref(), Some("/etc/cert.pem"));
        assert_eq!(updated.issuer.as_deref(), Some("WADM Self-Signed CA"));
    }
}
