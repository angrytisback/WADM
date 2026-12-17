//! SQLite persistence for DNS credentials (and, later, plans).

use super::credentials::CredentialCipher;
use super::plans::StoredPlan;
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
);
CREATE TABLE IF NOT EXISTS dns_plans (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    data TEXT NOT NULL
);";

impl DnsDatabase {
    pub fn new(db_path: PathBuf, cipher: CredentialCipher) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;",
        )?;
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

    /// Inserts or replaces a plan.
    pub fn save_plan(&self, plan: &StoredPlan) -> Result<(), String> {
        let data = serde_json::to_string(plan).map_err(|e| format!("cannot encode plan: {e}"))?;
        let status = serde_json::to_value(plan.status)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        self.conn()
            .execute(
                "INSERT INTO dns_plans (id, owner, status, expires_at, data) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET owner = excluded.owner, status = excluded.status,
                     expires_at = excluded.expires_at, data = excluded.data",
                params![plan.id, plan.owner, status, plan.expires_at, data],
            )
            .map(|_| ())
            .map_err(|e| format!("cannot store plan: {e}"))
    }

    pub fn load_plan(&self, id: &str) -> Result<Option<StoredPlan>, String> {
        let data: Option<String> = self
            .conn()
            .query_row(
                "SELECT data FROM dns_plans WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("cannot read plan: {e}"))?;
        data.map(|d| serde_json::from_str(&d).map_err(|e| format!("corrupt plan: {e}")))
            .transpose()
    }

    /// Ids of plans whose stored status equals `status` (`"applying"`, ...).
    pub fn plan_ids_with_status(&self, status: &str) -> Result<Vec<String>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT id FROM dns_plans WHERE status = ?1")
            .map_err(|e| format!("cannot list plans: {e}"))?;
        let rows = stmt
            .query_map(params![status], |r| r.get::<_, String>(0))
            .map_err(|e| format!("cannot list plans: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("cannot list plans: {e}"))
    }

    /// Deletes never-applied plans that expired before `before_unix`.
    pub fn purge_stale_plans(&self, before_unix: i64) -> Result<usize, String> {
        self.conn()
            .execute(
                "DELETE FROM dns_plans WHERE status = 'pending' AND expires_at < ?1",
                params![before_unix],
            )
            .map_err(|e| format!("cannot purge plans: {e}"))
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

    fn sample_plan(id: &str, status: crate::dns::plans::PlanStatus, expires_at: i64) -> StoredPlan {
        use crate::dns::planner::{PlanAction, PlanItem};
        use crate::dns::plans::{ItemState, PlanKind, StoredItem};
        use crate::dns::{DesiredRecord, RecordType};
        StoredPlan {
            id: id.into(),
            owner: "alice".into(),
            zone_id: "zone1".into(),
            zone_name: "example.com".into(),
            kind: PlanKind::Panel,
            app_id: None,
            items: vec![StoredItem {
                item: PlanItem {
                    index: 0,
                    desired: DesiredRecord {
                        rtype: RecordType::A,
                        name: "panel.example.com".into(),
                        content: "203.0.113.5".into(),
                        ttl: 300,
                        priority: None,
                        proxied: false,
                    },
                    action: PlanAction::Create,
                },
                state: ItemState::Pending,
            }],
            status,
            expires_at,
        }
    }

    #[test]
    fn plan_round_trips_and_save_replaces() {
        use crate::dns::plans::PlanStatus;
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path());
        assert_eq!(db.load_plan("p1").unwrap(), None);
        let mut plan = sample_plan("p1", PlanStatus::Pending, 1000);
        db.save_plan(&plan).unwrap();
        assert_eq!(db.load_plan("p1").unwrap(), Some(plan.clone()));
        plan.status = PlanStatus::Applied;
        db.save_plan(&plan).unwrap();
        assert_eq!(
            db.load_plan("p1").unwrap().unwrap().status,
            PlanStatus::Applied
        );
    }

    #[test]
    fn purge_removes_only_expired_never_applied_plans() {
        use crate::dns::plans::PlanStatus;
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path());
        db.save_plan(&sample_plan("old-pending", PlanStatus::Pending, 100))
            .unwrap();
        db.save_plan(&sample_plan("old-applied", PlanStatus::Applied, 100))
            .unwrap();
        db.save_plan(&sample_plan("fresh-pending", PlanStatus::Pending, 10_000))
            .unwrap();
        assert_eq!(db.purge_stale_plans(5000).unwrap(), 1);
        assert!(db.load_plan("old-pending").unwrap().is_none());
        assert!(
            db.load_plan("old-applied").unwrap().is_some(),
            "applied plans are needed for revert"
        );
        assert!(db.load_plan("fresh-pending").unwrap().is_some());
    }
}
