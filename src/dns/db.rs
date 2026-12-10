//! SQLite persistence for DNS credentials (and, later, plans).

use super::credentials::CredentialCipher;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::PathBuf;
use std::sync::Mutex;

pub struct DnsDatabase {
    conn: Mutex<Connection>,
    cipher: CredentialCipher,
}

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS dns_credentials (
    provider TEXT PRIMARY KEY,
    secret BLOB NOT NULL,
    updated_at TEXT NOT NULL
);";

impl DnsDatabase {
    pub fn new(db_path: PathBuf, cipher: CredentialCipher) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
            cipher,
        })
    }

    pub fn new_in_memory(cipher: CredentialCipher) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
            cipher,
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_token(&self, provider: &str, token: &str) -> Result<(), String> {
        let blob = self.cipher.encrypt(token.as_bytes(), provider.as_bytes())?;
        self.conn()
            .execute(
                "INSERT INTO dns_credentials (provider, secret, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(provider) DO UPDATE SET secret = excluded.secret, updated_at = excluded.updated_at",
                params![provider, blob, Utc::now().to_rfc3339()],
            )
            .map(|_| ())
            .map_err(|e| format!("cannot store credential: {e}"))
    }

    pub fn get_token(&self, provider: &str) -> Result<Option<String>, String> {
        let blob: Option<Vec<u8>> = self
            .conn()
            .query_row(
                "SELECT secret FROM dns_credentials WHERE provider = ?1",
                params![provider],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("cannot read credential: {e}"))?;
        blob.map(|b| {
            let plain = self.cipher.decrypt(&b, provider.as_bytes())?;
            String::from_utf8(plain).map_err(|_| "stored credential is not valid UTF-8".to_string())
        })
        .transpose()
    }

    pub fn delete_token(&self, provider: &str) -> Result<(), String> {
        self.conn()
            .execute(
                "DELETE FROM dns_credentials WHERE provider = ?1",
                params![provider],
            )
            .map(|_| ())
            .map_err(|e| format!("cannot delete credential: {e}"))
    }

    pub fn has_token(&self, provider: &str) -> bool {
        self.conn()
            .query_row(
                "SELECT 1 FROM dns_credentials WHERE provider = ?1",
                params![provider],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    #[cfg(test)]
    fn copy_row_for_test(&self, from: &str, to: &str) {
        self.conn()
            .execute(
                "INSERT INTO dns_credentials (provider, secret, updated_at)
                 SELECT ?2, secret, updated_at FROM dns_credentials WHERE provider = ?1",
                params![from, to],
            )
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(dir: &std::path::Path) -> DnsDatabase {
        let cipher = CredentialCipher::load_or_create(dir).unwrap();
        DnsDatabase::new(dir.join("wadm.db"), cipher).unwrap()
    }

    #[test]
    fn token_round_trips_and_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path());
        assert!(!db.has_token("cloudflare"));
        assert_eq!(db.get_token("cloudflare").unwrap(), None);
        db.set_token("cloudflare", "tok-one").unwrap();
        assert!(db.has_token("cloudflare"));
        assert_eq!(
            db.get_token("cloudflare").unwrap().as_deref(),
            Some("tok-one")
        );
        db.set_token("cloudflare", "tok-two").unwrap();
        assert_eq!(
            db.get_token("cloudflare").unwrap().as_deref(),
            Some("tok-two")
        );
    }

    #[test]
    fn token_is_not_stored_in_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path());
        db.set_token("cloudflare", "SUPER-SECRET-TOKEN-VALUE")
            .unwrap();
        // WAL mode: the value may live in the -wal file, so scan every file.
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().is_some_and(|n| n == ".wadm_dns_key") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                !bytes
                    .windows(b"SUPER-SECRET-TOKEN-VALUE".len())
                    .any(|w| w == b"SUPER-SECRET-TOKEN-VALUE"),
                "plaintext token found in {path:?}"
            );
        }
    }

    #[test]
    fn delete_token_removes_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path());
        db.set_token("cloudflare", "tok").unwrap();
        db.delete_token("cloudflare").unwrap();
        assert!(!db.has_token("cloudflare"));
        assert_eq!(db.get_token("cloudflare").unwrap(), None);
    }

    #[test]
    fn token_is_bound_to_its_provider_name() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path());
        db.set_token("cloudflare", "tok").unwrap();
        // A ciphertext copied to another provider row must not decrypt.
        db.copy_row_for_test("cloudflare", "other");
        assert!(db.get_token("other").is_err());
    }
}
