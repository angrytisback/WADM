//! Orchestration layer shared by the HTTP API and background jobs.

use super::cloudflare::CloudflareProvider;
use super::credentials::CredentialCipher;
use super::db::DnsDatabase;
use super::{DnsError, DnsProvider, Zone};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub const CLOUDFLARE: &str = "cloudflare";

pub struct DnsService {
    pub(crate) db: Arc<DnsDatabase>,
    base_url_override: Option<String>,
    retry_delays: Option<Vec<Duration>>,
}

impl DnsService {
    pub fn new(db: Arc<DnsDatabase>, base_url_override: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            db,
            base_url_override,
            retry_delays: None,
        })
    }

    /// Like [`Self::new`] with a custom retry schedule (tests use zero delays).
    pub fn new_with_retry_delays(
        db: Arc<DnsDatabase>,
        base_url_override: Option<String>,
        retry_delays: Vec<Duration>,
    ) -> Arc<Self> {
        Arc::new(Self {
            db,
            base_url_override,
            retry_delays: Some(retry_delays),
        })
    }

    /// Opens the credential store next to `db_path` (key file in the same directory).
    pub fn open(db_path: &Path) -> Result<Arc<Self>, String> {
        let data_dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let cipher = CredentialCipher::load_or_create(data_dir)?;
        let db = DnsDatabase::new(db_path.to_path_buf(), cipher)
            .map_err(|e| format!("cannot open DNS database: {e}"))?;
        Ok(Self::new(Arc::new(db), None))
    }

    pub fn is_connected(&self) -> bool {
        self.db.has_token(CLOUDFLARE)
    }

    fn build_provider(&self, token: &str) -> CloudflareProvider {
        let base = self
            .base_url_override
            .clone()
            .unwrap_or_else(CloudflareProvider::default_base_url);
        let provider = CloudflareProvider::new(&base, token);
        match &self.retry_delays {
            Some(delays) => provider.with_retry_delays(delays.clone()),
            None => provider,
        }
    }

    /// The provider for the stored token; `Unauthorized` when none is stored.
    pub async fn provider(&self) -> Result<Arc<dyn DnsProvider>, DnsError> {
        let token = self
            .db
            .get_token(CLOUDFLARE)
            .map_err(|_| DnsError::Upstream("the stored credential cannot be read".into()))?
            .ok_or(DnsError::Unauthorized)?;
        Ok(Arc::new(self.build_provider(&token)))
    }

    /// Verifies `token` and stores it only when it can edit at least one zone.
    pub async fn connect(&self, token: &str) -> Result<Vec<Zone>, DnsError> {
        let token = token.trim();
        let well_formed =
            !token.is_empty() && token.len() <= 512 && token.bytes().all(|b| b.is_ascii_graphic());
        if !well_formed {
            return Err(DnsError::Invalid(
                "the token looks malformed; paste only the API token, without spaces or line breaks"
                    .into(),
            ));
        }
        let zones = self.build_provider(token).verify_token().await?;
        self.db
            .set_token(CLOUDFLARE, token)
            .map_err(|_| DnsError::Upstream("could not store the credential".into()))?;
        Ok(zones)
    }

    pub fn disconnect(&self) -> Result<(), DnsError> {
        self.db
            .delete_token(CLOUDFLARE)
            .map_err(|_| DnsError::Upstream("could not remove the credential".into()))
    }
}
