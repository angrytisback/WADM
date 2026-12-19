//! Orchestration layer shared by the HTTP API and background jobs.

use super::cloudflare::CloudflareProvider;
use super::credentials::CredentialCipher;
use super::db::DnsDatabase;
use super::hetzner::HetznerDnsProvider;
use super::planner::{self, PlanAction};
use super::plans::{ItemState, PlanKind, PlanStatus, StoredItem, StoredPlan};
use super::verify::{self, Check, DohClient, DEFAULT_DOH_BASE};
use super::wizards::{self, ContainerRuntime, DockerCli};
use super::{in_zone, normalize_name, DesiredRecord, DnsError, DnsProvider, DnsRecord, Zone};
use crate::audit::AuditLogger;
use serde::Deserialize;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Container name of the App Store `mailserver` template.
pub const MAIL_CONTAINER: &str = "mailserver";
pub const CLOUDFLARE: &str = "cloudflare";
pub const HETZNER: &str = "hetzner";
pub const SUPPORTED_PROVIDERS: &[&str] = &[CLOUDFLARE, HETZNER];

pub struct DnsService {
    pub(crate) db: Arc<DnsDatabase>,
    base_url_override: Option<String>,
    hetzner_base_url_override: Option<String>,
    retry_delays: Option<Vec<Duration>>,
    plan_ttl: Duration,
    runtime: Arc<dyn ContainerRuntime>,
    doh: DohClient,
    audit: OnceLock<Arc<AuditLogger>>,
}

/// Construction options; `Default` is what production uses.
#[derive(Clone)]
pub struct DnsServiceOptions {
    pub base_url_override: Option<String>,
    pub hetzner_base_url_override: Option<String>,
    pub retry_delays: Option<Vec<Duration>>,
    pub plan_ttl: Duration,
    /// How container commands run; `None` uses the docker CLI.
    pub runtime: Option<Arc<dyn ContainerRuntime>>,
    /// DNS-over-HTTPS endpoint for the verification checklist (`WADM_DOH_BASE`).
    pub doh_base: Option<String>,
}

impl Default for DnsServiceOptions {
    fn default() -> Self {
        Self {
            base_url_override: None,
            hetzner_base_url_override: None,
            retry_delays: None,
            plan_ttl: Duration::from_secs(30 * 60),
            runtime: None,
            doh_base: None,
        }
    }
}

/// What a wizard is asked to prepare. For `Panel`, `domain` is the panel hostname.
#[derive(Debug, Clone, Deserialize)]
pub struct PlanRequest {
    pub kind: PlanKind,
    pub domain: String,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub ip6: Option<Ipv6Addr>,
}

impl DnsService {
    pub fn with_options(db: Arc<DnsDatabase>, options: DnsServiceOptions) -> Arc<Self> {
        Arc::new(Self {
            db,
            base_url_override: options.base_url_override,
            hetzner_base_url_override: options.hetzner_base_url_override,
            retry_delays: options.retry_delays,
            plan_ttl: options.plan_ttl,
            runtime: options.runtime.unwrap_or_else(|| Arc::new(DockerCli)),
            doh: DohClient::new(options.doh_base.as_deref().unwrap_or(DEFAULT_DOH_BASE)),
            audit: OnceLock::new(),
        })
    }

    pub fn new(db: Arc<DnsDatabase>, base_url_override: Option<String>) -> Arc<Self> {
        Self::with_options(
            db,
            DnsServiceOptions {
                base_url_override,
                ..DnsServiceOptions::default()
            },
        )
    }

    /// Like [`Self::new`] with a custom retry schedule (tests use zero delays).
    pub fn new_with_retry_delays(
        db: Arc<DnsDatabase>,
        base_url_override: Option<String>,
        retry_delays: Vec<Duration>,
    ) -> Arc<Self> {
        Self::with_options(
            db,
            DnsServiceOptions {
                base_url_override,
                retry_delays: Some(retry_delays),
                ..DnsServiceOptions::default()
            },
        )
    }

    /// Lets background jobs write audit entries. Only the first call has an effect.
    pub fn attach_audit(&self, audit: Arc<AuditLogger>) {
        let _ = self.audit.set(audit);
    }

    fn audit(&self, owner: &str, action: &str, resource: &str, status: &str, details: &str) {
        if let Some(audit) = self.audit.get() {
            audit.log(
                owner,
                "admin",
                action,
                Some(resource),
                "job",
                status,
                Some(details),
            );
        }
    }

    fn load(&self, id: &str) -> Result<StoredPlan, String> {
        self.db
            .load_plan(id)?
            .ok_or_else(|| "plan not found".to_string())
    }

    fn save(&self, plan: &StoredPlan) {
        if let Err(e) = self.db.save_plan(plan) {
            log::error!("DNS plan {} could not be saved: {e}", plan.id);
        }
    }

    /// A plan interrupted by a restart would stay `Applying` forever; mark such
    /// plans `Incomplete` so they can be applied again.
    pub fn recover_interrupted_plans(&self) {
        for id in self.db.plan_ids_with_status("applying").unwrap_or_default() {
            if let Ok(mut plan) = self.load(&id) {
                plan.status = PlanStatus::Incomplete;
                self.save(&plan);
            }
        }
    }

    /// The connected provider and the zone that contains `name` (a leading `*.` is
    /// ignored), preferring the most specific zone.
    pub async fn zone_for(&self, name: &str) -> Result<(Arc<dyn DnsProvider>, Zone), DnsError> {
        let provider = self.provider().await?;
        let name = normalize_name(name.trim_start_matches("*."))?;
        let zones = provider.list_zones().await?;
        let zone = zones
            .into_iter()
            .filter(|z| in_zone(&name, &z.name))
            .max_by_key(|z| z.name.len())
            .ok_or_else(|| {
                let label = match self.connected_provider() {
                    Some(HETZNER) => "Hetzner DNS",
                    _ => "Cloudflare",
                };
                DnsError::Invalid(format!(
                    "none of the connected {label} domains covers '{name}'"
                ))
            })?;
        Ok((provider, zone))
    }

    /// Computes (without writing anything) what the wizard would change.
    pub async fn create_plan(&self, user: &str, req: &PlanRequest) -> Result<StoredPlan, DnsError> {
        let name = normalize_name(&req.domain)?;
        let (provider, zone) = self.zone_for(&name).await?;
        let zone = &zone;

        let mut resolved_kind = req.kind;
        let resolved_app_id = req
            .app_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let desired = match req.kind {
            PlanKind::Panel => {
                let (v4, v6) = if req.ip.is_some() || req.ip6.is_some() {
                    (req.ip, req.ip6)
                } else {
                    let detected = wizards::detect_public_ips();
                    (detected.v4, detected.v6)
                };
                wizards::panel_records(&name, v4, v6)?
            }
            PlanKind::Mail => self.mail_desired_records(&name, req.ip, req.ip6).await?,
            PlanKind::App => {
                let app_id = resolved_app_id.as_deref().ok_or_else(|| {
                    DnsError::Invalid("app_id is required for app DNS plans".into())
                })?;
                if app_id == "mailserver" {
                    resolved_kind = PlanKind::Mail;
                    self.mail_desired_records(&name, req.ip, req.ip6).await?
                } else {
                    let template = crate::apps::manifest::get_app_templates()
                        .into_iter()
                        .find(|t| t.id == app_id)
                        .ok_or_else(|| {
                            DnsError::Invalid(format!("unknown app template '{app_id}'"))
                        })?;
                    let (v4, v6) = if req.ip.is_some() || req.ip6.is_some() {
                        (req.ip, req.ip6)
                    } else {
                        let detected = wizards::detect_public_ips();
                        (detected.v4, detected.v6)
                    };
                    wizards::app_records(&name, v4, v6, &template)?
                }
            }
        };

        let existing = provider.list_records(&zone.id).await?;
        let items = planner::plan(&zone.name, &desired, &existing)?;
        let now = chrono::Utc::now().timestamp();
        let plan = StoredPlan {
            id: uuid::Uuid::new_v4().to_string(),
            owner: user.to_string(),
            zone_id: zone.id.clone(),
            zone_name: zone.name.clone(),
            kind: resolved_kind,
            app_id: resolved_app_id,
            items: items
                .into_iter()
                .map(|item| StoredItem {
                    item,
                    state: ItemState::Pending,
                })
                .collect(),
            status: PlanStatus::Pending,
            expires_at: now
                .saturating_add(i64::try_from(self.plan_ttl.as_secs()).unwrap_or(i64::MAX)),
        };
        let _ = self.db.purge_stale_plans(now - 86_400);
        self.db
            .save_plan(&plan)
            .map_err(|_| DnsError::Upstream("could not store the plan".into()))?;
        Ok(plan)
    }

    async fn mail_desired_records(
        &self,
        domain: &str,
        ip: Option<Ipv4Addr>,
        ip6: Option<Ipv6Addr>,
    ) -> Result<Vec<DesiredRecord>, DnsError> {
        let container =
            wizards::inspect_mail_container(self.runtime.as_ref(), MAIL_CONTAINER).await;
        if !container.running {
            return Err(DnsError::NotReady {
                message: "The mail server is not running".into(),
                fix: "Start the Mailserver app, wait a minute, then try again.".into(),
            });
        }
        if !container.has_config_volume {
            return Err(DnsError::NotReady {
                message: "The installed mail stack cannot keep its DKIM keys".into(),
                fix: "update_mailserver_stack".into(),
            });
        }
        let (v4, v6) = if ip.is_some() || ip6.is_some() {
            (ip, ip6)
        } else {
            let detected = wizards::detect_public_ips();
            (detected.v4, detected.v6)
        };
        // Before generating a key (which restarts the container): fail early.
        wizards::ensure_public_ip(v4, v6)?;
        let dkim =
            wizards::read_or_create_dkim(self.runtime.as_ref(), MAIL_CONTAINER, domain).await?;
        wizards::mail_records(domain, v4, v6, &dkim)
    }

    /// The plan, only for its owner (anyone else gets `NotFound`).
    pub fn get_plan(&self, user: &str, id: &str) -> Result<StoredPlan, DnsError> {
        match self.db.load_plan(id) {
            Ok(Some(plan)) if plan.owner == user => Ok(plan),
            Ok(_) => Err(DnsError::NotFound("plan not found".into())),
            Err(_) => Err(DnsError::Upstream("could not read the plan".into())),
        }
    }

    fn start_operation(&self, plan: &mut StoredPlan) -> Result<PlanStatus, DnsError> {
        let prior = plan.status;
        plan.status = PlanStatus::Applying;
        self.db
            .save_plan(plan)
            .map_err(|_| DnsError::Upstream("could not store the plan".into()))?;
        Ok(prior)
    }

    /// Checks that the plan's records are publicly visible (owner only).
    pub async fn verify_plan(&self, user: &str, id: &str) -> Result<Vec<Check>, DnsError> {
        let plan = self.get_plan(user, id)?;
        Ok(verify::run_checks(&self.doh, &plan).await)
    }

    /// Validates ownership/expiry/state and marks the plan `Applying`;
    /// returns the status to restore if the job cannot be queued.
    pub fn begin_apply(&self, user: &str, id: &str) -> Result<PlanStatus, DnsError> {
        let mut plan = self.get_plan(user, id)?;
        match plan.status {
            PlanStatus::Applying => {
                return Err(DnsError::Conflict(
                    "This plan is already being processed".into(),
                ))
            }
            PlanStatus::Reverted => {
                return Err(DnsError::Conflict(
                    "This plan was already undone; create a new plan".into(),
                ))
            }
            _ => {}
        }
        let never_started = plan.items.iter().all(|i| i.state == ItemState::Pending);
        if never_started && chrono::Utc::now().timestamp() >= plan.expires_at {
            return Err(DnsError::NotFound(
                "This plan has expired. Create it again.".into(),
            ));
        }
        self.start_operation(&mut plan)
    }

    /// Validates and marks the plan `Applying` for a revert.
    pub fn begin_revert(&self, user: &str, id: &str) -> Result<PlanStatus, DnsError> {
        let mut plan = self.get_plan(user, id)?;
        if plan.status == PlanStatus::Applying {
            return Err(DnsError::Conflict(
                "This plan is already being processed".into(),
            ));
        }
        let has_changes = plan.items.iter().any(|i| {
            matches!(
                i.state,
                ItemState::Created { .. } | ItemState::Updated { .. }
            )
        });
        if !has_changes {
            return Err(DnsError::Invalid("This plan has nothing to undo".into()));
        }
        self.start_operation(&mut plan)
    }

    /// Puts a plan back to `status` after its job could not be queued.
    pub fn abort_operation(&self, id: &str, status: PlanStatus) {
        if let Ok(mut plan) = self.load(id) {
            plan.status = status;
            self.save(&plan);
        }
    }

    /// Applies the plan (job body). `Err` lists failed items.
    pub async fn run_apply(
        &self,
        plan_id: &str,
        overwrite: &[u32],
        log: &(dyn Fn(&str) + Send + Sync),
    ) -> Result<String, String> {
        let mut plan = self.load(plan_id)?;
        let provider = self.provider().await.map_err(|e| e.to_string())?;

        // Reconcile with reality first: a record may have appeared (or an earlier
        // ambiguous failure may in fact have succeeded) since the plan was made.
        let existing = provider
            .list_records(&plan.zone_id)
            .await
            .map_err(|e| e.to_string())?;
        let desired: Vec<DesiredRecord> =
            plan.items.iter().map(|i| i.item.desired.clone()).collect();
        let fresh =
            planner::plan(&plan.zone_name, &desired, &existing).map_err(|e| e.to_string())?;
        for (item, fresh) in plan.items.iter_mut().zip(fresh) {
            if !matches!(
                item.state,
                ItemState::Created { .. } | ItemState::Updated { .. }
            ) {
                item.item.action = fresh.action;
                item.state = ItemState::Pending;
            }
        }

        let mut notes: Vec<String> = Vec::new();
        let mut failure: Option<String> = None;
        for i in 0..plan.items.len() {
            if matches!(
                plan.items[i].state,
                ItemState::Created { .. } | ItemState::Updated { .. }
            ) {
                continue;
            }
            let desired = plan.items[i].item.desired.clone();
            let label = format!("{} {}", desired.rtype.as_str(), desired.name);
            match plan.items[i].item.action.clone() {
                PlanAction::Unchanged => {
                    log(&format!("already set: {label}"));
                }
                PlanAction::Create => match provider.create_record(&plan.zone_id, &desired).await {
                    Ok(record) => {
                        log(&format!("created {label}"));
                        notes.push(format!("created {label}"));
                        plan.items[i].state = ItemState::Created {
                            record_id: record.id,
                        };
                    }
                    Err(e) => {
                        log(&format!("failed {label}: {e}"));
                        failure = Some(format!("{label}: {e}"));
                        plan.items[i].state = ItemState::Failed {
                            message: e.to_string(),
                        };
                        self.save(&plan);
                        break;
                    }
                },
                PlanAction::Conflict { existing } => {
                    if !overwrite.contains(&plan.items[i].item.index) {
                        log(&format!(
                            "kept the existing record for {label} (not approved)"
                        ));
                        plan.items[i].state = ItemState::Skipped;
                    } else {
                        let mut duplicates = existing;
                        let first = duplicates.remove(0);
                        match provider
                            .update_record(&plan.zone_id, &first.id, &desired)
                            .await
                        {
                            Err(e) => {
                                log(&format!("failed {label}: {e}"));
                                failure = Some(format!("{label}: {e}"));
                                plan.items[i].state = ItemState::Failed {
                                    message: e.to_string(),
                                };
                                self.save(&plan);
                                break;
                            }
                            Ok(_) => {
                                let mut removed = Vec::new();
                                for dup in duplicates {
                                    match provider.delete_record(&plan.zone_id, &dup.id).await {
                                        Ok(()) => removed.push(dup),
                                        Err(e) => {
                                            log(&format!(
                                                "could not remove a duplicate {label}: {e}"
                                            ));
                                            failure = Some(format!("duplicate {label}: {e}"));
                                        }
                                    }
                                }
                                let note = format!("replaced {label} (was {})", first.content);
                                log(&note);
                                notes.push(note);
                                plan.items[i].state = ItemState::Updated {
                                    record_id: first.id.clone(),
                                    previous: first,
                                    removed,
                                };
                            }
                        }
                    }
                }
            }
            self.save(&plan);
        }

        let all_done = plan.items.iter().all(|i| {
            matches!(
                i.state,
                ItemState::Created { .. } | ItemState::Updated { .. }
            ) || i.item.action == PlanAction::Unchanged
        });
        plan.status = if all_done {
            PlanStatus::Applied
        } else {
            PlanStatus::Incomplete
        };
        let summary = if notes.is_empty() {
            format!("nothing to change in {}", plan.zone_name)
        } else {
            notes.join("; ")
        };
        match &failure {
            None => self.audit(&plan.owner, "DNS_PLAN_APPLY", &plan.id, "SUCCESS", &summary),
            Some(f) => self.audit(
                &plan.owner,
                "DNS_PLAN_APPLY",
                &plan.id,
                "FAILURE",
                &format!("{f}. Done so far: {summary}"),
            ),
        }
        self.save(&plan);
        match failure {
            None => Ok(summary),
            Some(f) => Err(f),
        }
    }

    /// Undoes what the plan changed (job body).
    pub async fn run_revert(
        &self,
        plan_id: &str,
        log: &(dyn Fn(&str) + Send + Sync),
    ) -> Result<String, String> {
        let mut plan = self.load(plan_id)?;
        let provider = self.provider().await.map_err(|e| e.to_string())?;
        let mut notes: Vec<String> = Vec::new();
        let mut failures: Vec<String> = Vec::new();

        for i in (0..plan.items.len()).rev() {
            let label = format!(
                "{} {}",
                plan.items[i].item.desired.rtype.as_str(),
                plan.items[i].item.desired.name
            );
            match plan.items[i].state.clone() {
                ItemState::Created { record_id } => {
                    match provider.delete_record(&plan.zone_id, &record_id).await {
                        Ok(()) | Err(DnsError::NotFound(_)) => {
                            log(&format!("removed {label}"));
                            notes.push(format!("removed {label}"));
                            plan.items[i].state = ItemState::Pending;
                        }
                        Err(e) => {
                            log(&format!("failed to remove {label}: {e}"));
                            failures.push(format!("{label}: {e}"));
                        }
                    }
                }
                ItemState::Updated {
                    record_id,
                    previous,
                    removed,
                } => {
                    let restore = provider
                        .update_record(&plan.zone_id, &record_id, &desired_from(&previous))
                        .await;
                    let mut ok = restore.is_ok();
                    if let Err(e) = restore {
                        log(&format!("failed to restore {label}: {e}"));
                        failures.push(format!("{label}: {e}"));
                    }
                    for r in &removed {
                        if let Err(e) = provider
                            .create_record(&plan.zone_id, &desired_from(r))
                            .await
                        {
                            ok = false;
                            log(&format!("failed to restore a duplicate {label}: {e}"));
                            failures.push(format!("duplicate {label}: {e}"));
                        }
                    }
                    if ok {
                        log(&format!("restored {label} (value {})", previous.content));
                        notes.push(format!("restored {label} (value {})", previous.content));
                        plan.items[i].state = ItemState::Pending;
                    }
                }
                _ => {}
            }
        }

        plan.status = if failures.is_empty() {
            PlanStatus::Reverted
        } else {
            PlanStatus::Incomplete
        };
        let summary = if notes.is_empty() {
            "nothing to undo".to_string()
        } else {
            notes.join("; ")
        };
        if failures.is_empty() {
            self.audit(
                &plan.owner,
                "DNS_PLAN_REVERT",
                &plan.id,
                "SUCCESS",
                &summary,
            );
        } else {
            self.audit(
                &plan.owner,
                "DNS_PLAN_REVERT",
                &plan.id,
                "FAILURE",
                &format!("{}. Done so far: {summary}", failures.join("; ")),
            );
        }
        self.save(&plan);
        if failures.is_empty() {
            Ok(summary)
        } else {
            Err(failures.join("; "))
        }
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
        // Test-only override, read once at start-up like WADM_CLOUDFLARE_API_BASE.
        let doh_base = std::env::var("WADM_DOH_BASE")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let service = Self::with_options(
            Arc::new(db),
            DnsServiceOptions {
                doh_base,
                ..DnsServiceOptions::default()
            },
        );
        service.recover_interrupted_plans();
        Ok(service)
    }

    /// The currently connected DNS provider identifier, if any.
    pub fn connected_provider(&self) -> Option<&'static str> {
        if self.db.has_token(CLOUDFLARE) {
            Some(CLOUDFLARE)
        } else if self.db.has_token(HETZNER) {
            Some(HETZNER)
        } else {
            None
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected_provider().is_some()
    }

    pub fn is_provider_connected(&self, provider: &str) -> bool {
        self.db.has_token(provider)
    }

    fn build_cloudflare(&self, token: &str) -> CloudflareProvider {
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

    fn build_hetzner(&self, token: &str) -> HetznerDnsProvider {
        let base = self
            .hetzner_base_url_override
            .clone()
            .unwrap_or_else(HetznerDnsProvider::default_base_url);
        let provider = HetznerDnsProvider::new(&base, token);
        match &self.retry_delays {
            Some(delays) => provider.with_retry_delays(delays.clone()),
            None => provider,
        }
    }

    fn build_provider_for(
        &self,
        provider: &str,
        token: &str,
    ) -> Result<Arc<dyn DnsProvider>, DnsError> {
        match provider {
            CLOUDFLARE => Ok(Arc::new(self.build_cloudflare(token))),
            HETZNER => Ok(Arc::new(self.build_hetzner(token))),
            _ => Err(DnsError::NotFound(format!(
                "unknown DNS provider '{provider}'"
            ))),
        }
    }

    /// The provider for the stored token; `Unauthorized` when none is stored.
    pub async fn provider(&self) -> Result<Arc<dyn DnsProvider>, DnsError> {
        let active = self.connected_provider().ok_or(DnsError::Unauthorized)?;
        let token = self
            .db
            .get_token(active)
            .map_err(|_| DnsError::Upstream("the stored credential cannot be read".into()))?
            .ok_or(DnsError::Unauthorized)?;
        self.build_provider_for(active, &token)
    }

    /// Verifies `token` against `provider`, stores it, and clears any other
    /// supported provider's token so a single active provider owns DNS operations.
    pub async fn connect_provider(
        &self,
        provider: &str,
        token: &str,
    ) -> Result<Vec<Zone>, DnsError> {
        if !SUPPORTED_PROVIDERS.contains(&provider) {
            return Err(DnsError::NotFound(format!(
                "unknown DNS provider '{provider}'"
            )));
        }
        let token = token.trim();
        let well_formed =
            !token.is_empty() && token.len() <= 512 && token.bytes().all(|b| b.is_ascii_graphic());
        if !well_formed {
            return Err(DnsError::Invalid(
                "the token looks malformed; paste only the API token, without spaces or line breaks"
                    .into(),
            ));
        }
        let zones = self
            .build_provider_for(provider, token)?
            .verify_token()
            .await?;
        self.db
            .set_token(provider, token)
            .map_err(|_| DnsError::Upstream("could not store the credential".into()))?;
        for &other in SUPPORTED_PROVIDERS {
            if other != provider {
                self.db.delete_token(other).map_err(|_| {
                    DnsError::Upstream("could not remove the previous credential".into())
                })?;
            }
        }
        Ok(zones)
    }

    pub fn disconnect_provider(&self, provider: &str) -> Result<(), DnsError> {
        if !SUPPORTED_PROVIDERS.contains(&provider) {
            return Err(DnsError::NotFound(format!(
                "unknown DNS provider '{provider}'"
            )));
        }
        self.db
            .delete_token(provider)
            .map_err(|_| DnsError::Upstream("could not remove the credential".into()))
    }

    /// Verifies `token` and stores it only when it can edit at least one zone.
    pub async fn connect(&self, token: &str) -> Result<Vec<Zone>, DnsError> {
        self.connect_provider(CLOUDFLARE, token).await
    }

    pub fn disconnect(&self) -> Result<(), DnsError> {
        for &provider in SUPPORTED_PROVIDERS {
            self.db
                .delete_token(provider)
                .map_err(|_| DnsError::Upstream("could not remove the credential".into()))?;
        }
        Ok(())
    }
}

fn desired_from(record: &DnsRecord) -> DesiredRecord {
    DesiredRecord {
        rtype: record.rtype,
        name: record.name.clone(),
        content: record.content.clone(),
        ttl: record.ttl,
        priority: record.priority,
        proxied: record.proxied,
    }
}
