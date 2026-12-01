//! Background event consumer and periodic maintenance workers.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::Receiver;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use crate::ports::errors::PortError;

use crate::application::use_cases::token_utils::{SESSION_BLACKLIST_TTL, blacklist_sessions};
use crate::application::workers::events::AppEvent;
use crate::application::workers::templates::{MailTemplateEngine, MailTemplateKind};
use crate::domain::value_objects::EmailAddress;
use crate::ports::cache::TokenStore;
use crate::ports::repositories::{
    AuditLogRepository, AuditOutbox, SessionRepository, UserRepository,
};
use crate::ports::services::MailProvider;
use chrono::Utc;

/// Background consumer that processes events from the application event bus.
pub struct EventWorker {
    receiver: Receiver<AppEvent>,
    mail_provider: Arc<dyn MailProvider>,
    audit_repo: Arc<dyn AuditLogRepository>,
    base_url: String,
    templates: MailTemplateEngine,
    verification_ttl_secs: u64,
    password_reset_ttl_secs: u64,
    outbox: Option<OutboxDrain>,
}

/// Durable audit outbox plus how the worker drains it.
struct OutboxDrain {
    outbox: Arc<dyn AuditOutbox>,
    wake: Arc<Notify>,
    batch_size: u32,
    poll_interval: Duration,
}

impl std::fmt::Debug for EventWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventWorker")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

/// Maximum number of e-mails delivered concurrently by [`EventWorker::run`].
const MAIL_CONCURRENCY: usize = 8;

/// Maximum number of e-mail deliveries queued or in flight; further e-mail
/// events are dropped (and counted) instead of growing memory without bound.
const MAIL_MAX_PENDING: usize = 256;

/// Upper bound for a single e-mail delivery attempt.
const MAIL_SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// A rendered outbound e-mail.
struct OutboundMail {
    to: EmailAddress,
    subject: String,
    text: String,
    html: String,
    kind: &'static str,
}

impl EventWorker {
    /// Creates a new [`EventWorker`].
    #[must_use]
    pub fn new(
        receiver: Receiver<AppEvent>,
        mail_provider: Arc<dyn MailProvider>,
        audit_repo: Arc<dyn AuditLogRepository>,
        base_url: String,
    ) -> Self {
        Self {
            receiver,
            mail_provider,
            audit_repo,
            base_url,
            templates: MailTemplateEngine::default(),
            verification_ttl_secs: 86_400,
            password_reset_ttl_secs: 3_600,
            outbox: None,
        }
    }

    /// Configures the customizable transactional e-mail template engine.
    #[must_use]
    pub fn with_templates(mut self, templates: MailTemplateEngine) -> Self {
        self.templates = templates;
        self
    }

    /// Configures token expiry durations (in seconds) displayed in transactional e-mails.
    #[must_use]
    pub const fn with_mail_ttls(
        mut self,
        verification_ttl_secs: u64,
        password_reset_ttl_secs: u64,
    ) -> Self {
        self.verification_ttl_secs = verification_ttl_secs;
        self.password_reset_ttl_secs = password_reset_ttl_secs;
        self
    }

    /// Drains the durable audit outbox: immediately when `wake` is notified and
    /// at least every `poll_interval` (which also picks up entries enqueued by
    /// other replicas or left over from a crash).
    #[must_use]
    pub fn with_audit_outbox(
        mut self,
        outbox: Arc<dyn AuditOutbox>,
        wake: Arc<Notify>,
        batch_size: u32,
        poll_interval: Duration,
    ) -> Self {
        self.outbox = Some(OutboxDrain {
            outbox,
            wake,
            batch_size: batch_size.max(1),
            poll_interval,
        });
        self
    }

    /// Runs the worker event loop until shutdown signal or channel closure.
    ///
    /// Audit events are persisted in order on this task. E-mails are delivered
    /// on separate tasks with bounded concurrency and a per-send timeout, so a
    /// slow mail server can never delay audit persistence.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        info!("event worker background task started");

        let mail_slots = Arc::new(Semaphore::new(MAIL_CONCURRENCY));
        let mut mail_tasks: JoinSet<()> = JoinSet::new();

        // When every stop sender is gone (embedded use via `build_app`) the stop
        // branch is disabled instead of polled: a closed `watch` channel resolves
        // immediately and would otherwise turn this loop into a busy spin. The
        // worker then runs until the event bus is closed.
        let mut stop_channel_open = true;

        let wake = self.outbox.as_ref().map(|o| o.wake.clone());
        let mut outbox_ticker = self.outbox.as_ref().map(|o| {
            let mut ticker = tokio::time::interval(o.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker
        });

        loop {
            tokio::select! {
                () = async {
                    match &wake {
                        Some(wake) => wake.notified().await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.drain_outbox().await;
                }
                () = async {
                    match outbox_ticker.as_mut() {
                        Some(ticker) => { ticker.tick().await; }
                        None => std::future::pending().await,
                    }
                } => {
                    self.drain_outbox().await;
                    self.report_outbox_backlog().await;
                }
                changed = shutdown.changed(), if stop_channel_open => {
                    match changed {
                        Ok(()) if *shutdown.borrow() => {
                            info!("event worker received shutdown signal; stopping");
                            break;
                        }
                        Ok(()) => {}
                        Err(_) => {
                            stop_channel_open = false;
                            debug!("event worker stop channel closed; running until the event bus closes");
                        }
                    }
                }
                Some(joined) = mail_tasks.join_next(), if !mail_tasks.is_empty() => {
                    if let Err(e) = joined {
                        error!(error = %e, "mail delivery task failed");
                    }
                }
                maybe_event = self.receiver.recv() => {
                    let Some(event) = maybe_event else {
                        info!("event worker channel closed; stopping");
                        break;
                    };
                    self.route_event(event, &mut mail_tasks, &mail_slots).await;
                }
            }
        }

        // Drain any remaining buffered events before completing shutdown
        self.drain().await;
        while let Some(joined) = mail_tasks.join_next().await {
            if let Err(e) = joined {
                error!(error = %e, "mail delivery task failed");
            }
        }
        info!("event worker drained all pending events and stopped");
    }

    /// Persists audit events inline and hands e-mails to the bounded mail pool.
    async fn route_event(
        &self,
        event: AppEvent,
        mail_tasks: &mut JoinSet<()>,
        mail_slots: &Arc<Semaphore>,
    ) {
        let Some(mail) = self.render_mail(&event) else {
            self.handle_event(event).await;
            return;
        };

        if mail_tasks.len() >= MAIL_MAX_PENDING {
            metrics::counter!("korgan_events_dropped_total", "kind" => mail.kind, "reason" => "mail_backlog")
                .increment(1);
            warn!(kind = mail.kind, "mail backlog full; e-mail dropped");
            return;
        }

        let provider = self.mail_provider.clone();
        let slots = mail_slots.clone();
        mail_tasks.spawn(async move {
            let Ok(_permit) = slots.acquire_owned().await else {
                return;
            };
            deliver_mail(provider.as_ref(), &mail).await;
        });
    }

    /// Drains and processes all currently buffered events in the channel.
    ///
    /// Also empties the durable audit outbox, so short-lived processes (CLI
    /// commands) leave nothing behind.
    pub async fn drain(&mut self) {
        while let Ok(event) = self.receiver.try_recv() {
            self.handle_event(event).await;
        }
        self.drain_outbox().await;
    }

    /// Moves queued audit entries into the chain, batch by batch, until the
    /// outbox is empty or a batch fails (the next wake-up or tick retries).
    async fn drain_outbox(&self) {
        let Some(drain) = &self.outbox else {
            return;
        };
        loop {
            match drain.outbox.drain(drain.batch_size).await {
                Ok(moved) if moved >= drain.batch_size => {}
                Ok(_) => break,
                Err(e) => {
                    error!(error = %e, "failed to drain the audit outbox; will retry");
                    break;
                }
            }
        }
    }

    /// Publishes the outbox backlog as a gauge.
    async fn report_outbox_backlog(&self) {
        let Some(drain) = &self.outbox else {
            return;
        };
        if let Ok(pending) = drain.outbox.pending().await {
            // Prometheus gauges require f64; outbox backlog is well below 2^53 records.
            #[allow(clippy::cast_precision_loss)]
            metrics::gauge!("korgan_audit_outbox_pending").set(pending as f64);
        }
    }

    /// Processes a single background event to completion.
    pub async fn handle_event(&self, event: AppEvent) {
        if let Some(mail) = self.render_mail(&event) {
            deliver_mail(self.mail_provider.as_ref(), &mail).await;
            return;
        }
        if let AppEvent::LogAudit(mut entry) = event
            && let Err(e) = self.audit_repo.append_and_chain(&mut entry).await
        {
            error!(
                error = %e,
                event_type = %entry.event_type,
                request_id = %entry.request_id,
                "failed to append audit log"
            );
        }
    }

    /// Renders e-mail events; returns `None` for non-mail events.
    fn render_mail(&self, event: &AppEvent) -> Option<OutboundMail> {
        let base = self.base_url.trim_end_matches('/');
        let secs_to_hours_ceil = |secs: u64| {
            secs.saturating_add(3_599)
                .checked_div(3_600)
                .unwrap_or(1)
                .max(1)
        };
        match event {
            AppEvent::SendVerificationEmail { to, token } => {
                let link = format!("{base}/verify-email?token={token}");
                let hours = secs_to_hours_ceil(self.verification_ttl_secs);
                let rendered = self
                    .templates
                    .render(MailTemplateKind::Verification, &link, hours);
                Some(OutboundMail {
                    to: to.clone(),
                    subject: rendered.subject,
                    text: rendered.text,
                    html: rendered.html,
                    kind: rendered.kind,
                })
            }
            AppEvent::SendPasswordResetEmail { to, token } => {
                let link = format!("{base}/reset-password?token={token}");
                let hours = secs_to_hours_ceil(self.password_reset_ttl_secs);
                let rendered = self
                    .templates
                    .render(MailTemplateKind::PasswordReset, &link, hours);
                Some(OutboundMail {
                    to: to.clone(),
                    subject: rendered.subject,
                    text: rendered.text,
                    html: rendered.html,
                    kind: rendered.kind,
                })
            }
            AppEvent::LogAudit(_) => None,
        }
    }
}

/// Delay before each retry of a failed e-mail delivery (so at most `1 + len` attempts).
const MAIL_RETRY_BACKOFF: [Duration; 2] = [Duration::from_millis(500), Duration::from_secs(2)];

/// Delivers one e-mail, bounded per attempt by [`MAIL_SEND_TIMEOUT`]; failures are logged.
async fn deliver_mail(provider: &dyn MailProvider, mail: &OutboundMail) {
    deliver_mail_with_backoff(provider, mail, &MAIL_RETRY_BACKOFF).await;
}

/// Sends one e-mail, retrying **explicit transient failures** (the provider answered with
/// an external-service/availability error) after each delay in `backoff`.
///
/// A timeout is deliberately *not* retried: the request may already have reached the
/// provider, and a second send would deliver a duplicate security e-mail. Non-transient
/// errors (anything that is not an external-service/availability error) are not retried
/// either.
async fn deliver_mail_with_backoff(
    provider: &dyn MailProvider,
    mail: &OutboundMail,
    backoff: &[Duration],
) {
    let mut attempt: usize = 0;
    loop {
        let send = provider.send_email(&mail.to, &mail.subject, &mail.text, &mail.html);
        match tokio::time::timeout(MAIL_SEND_TIMEOUT, send).await {
            Ok(Ok(())) => return,
            Ok(Err(e)) => {
                let transient = matches!(
                    e,
                    PortError::ExternalService { .. } | PortError::ServiceUnavailable { .. }
                );
                if let (true, Some(delay)) = (transient, backoff.get(attempt)) {
                    warn!(
                        error = %e,
                        recipient = %mail.to,
                        kind = mail.kind,
                        attempt = attempt + 1,
                        retry_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "e-mail dispatch failed; retrying"
                    );
                    tokio::time::sleep(*delay).await;
                    attempt += 1;
                    continue;
                }
                error!(error = %e, recipient = %mail.to, kind = mail.kind, attempts = attempt + 1, "failed to dispatch e-mail");
                return;
            }
            Err(_) => {
                error!(
                    timeout_secs = MAIL_SEND_TIMEOUT.as_secs(),
                    recipient = %mail.to,
                    kind = mail.kind,
                    "e-mail delivery timed out (not retried: it may have been delivered)"
                );
                return;
            }
        }
    }
}

/// Periodic garbage collection worker that purges expired sessions, stale
/// unverified user accounts, and grace-period-elapsed `pending_deletion` accounts.
pub struct RetentionGcWorker {
    session_repo: Arc<dyn SessionRepository>,
    user_repo: Arc<dyn UserRepository>,
    token_store: Option<Arc<dyn TokenStore>>,
    interval: Duration,
    batch_size: u32,
    unverified_retention: Duration,
}

impl std::fmt::Debug for RetentionGcWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetentionGcWorker")
            .field("interval", &self.interval)
            .field("batch_size", &self.batch_size)
            .field("unverified_retention", &self.unverified_retention)
            .finish_non_exhaustive()
    }
}

impl RetentionGcWorker {
    /// Creates a new [`RetentionGcWorker`].
    #[must_use]
    pub fn new(
        session_repo: Arc<dyn SessionRepository>,
        user_repo: Arc<dyn UserRepository>,
        interval: Duration,
        batch_size: u32,
        unverified_retention: Duration,
    ) -> Self {
        Self {
            session_repo,
            user_repo,
            token_store: None,
            interval,
            batch_size,
            unverified_retention,
        }
    }

    /// Attaches a distributed [`TokenStore`] so active sessions revoked during
    /// account deletion GC are immediately blacklisted across replicas.
    #[must_use]
    pub fn with_token_store(mut self, token_store: Arc<dyn TokenStore>) -> Self {
        self.token_store = Some(token_store);
        self
    }

    /// Runs periodic purging until shutdown is requested.
    ///
    /// A purge step that is still waiting (for example on a database
    /// connection) is cancelled when shutdown is requested.
    pub async fn run(self, shutdown: watch::Receiver<bool>) {
        info!(
            interval_secs = self.interval.as_secs(),
            batch_size = self.batch_size,
            "retention GC worker started"
        );
        let this = &self;
        run_periodic("retention GC worker", self.interval, shutdown, || {
            this.purge_once()
        })
        .await;
    }

    /// Purges expired sessions, stale unverified accounts, and due pending-deletion accounts once.
    pub async fn purge_once(&self) {
        // 1. Purge expired sessions
        match self.session_repo.purge_expired(self.batch_size).await {
            Ok(count) => {
                if count > 0 {
                    info!(
                        purged_sessions = count,
                        "retention GC purged expired sessions"
                    );
                }
            }
            Err(e) => {
                error!(error = %e, "retention GC failed to purge expired sessions");
            }
        }

        // 2. Purge stale unverified user accounts
        let now = Utc::now();
        let cutoff_chrono = chrono::Duration::from_std(self.unverified_retention)
            .unwrap_or_else(|_| chrono::Duration::days(7));
        let cutoff = crate::domain::time::saturating_sub(now, cutoff_chrono);

        match self
            .user_repo
            .purge_expired_unverified(cutoff, self.batch_size)
            .await
        {
            Ok(count) => {
                if count > 0 {
                    info!(
                        purged_unverified_users = count,
                        "retention GC purged unverified users"
                    );
                }
            }
            Err(e) => {
                error!(error = %e, "retention GC failed to purge expired unverified users");
            }
        }

        // 3. Permanently anonymize/purge accounts whose deletion grace period has elapsed
        match self
            .user_repo
            .find_due_for_deletion(now, self.batch_size)
            .await
        {
            Ok(due_users) => {
                let mut purged_count: u64 = 0;
                for user_id in due_users {
                    // Atomically verify eligibility (`status = 'pending_deletion' AND deletion_scheduled_at <= now`),
                    // anonymize PII, and delete `sessions` FIRST so a concurrent `cancel_deletion`
                    // can never lose its active sessions (eliminates TOCTOU race).
                    let mut session_ids_to_blacklist =
                        match self.user_repo.anonymize_and_purge_user(&user_id, now).await {
                            Ok(Some(purged_sessions)) => {
                                purged_count = purged_count.saturating_add(1);
                                purged_sessions
                            }
                            Ok(None) => {
                                // User cancelled deletion or was already processed concurrently.
                                continue;
                            }
                            Err(e) => {
                                error!(
                                    error = %e,
                                    user_id = %user_id,
                                    "retention GC failed to anonymize/purge due user"
                                );
                                continue;
                            }
                        };

                    // Also revoke in `session_repo` for adapters whose `anonymize_and_purge_user`
                    // does not cascade-delete `sessions` directly (e.g. in-memory test adapters).
                    match self
                        .session_repo
                        .revoke_all_user_sessions(&user_id, None, "account_deleted")
                        .await
                    {
                        Ok(extra_revoked) => {
                            for sid in extra_revoked {
                                if !session_ids_to_blacklist.contains(&sid) {
                                    session_ids_to_blacklist.push(sid);
                                }
                            }
                        }
                        Err(e) => {
                            error!(
                                error = %e,
                                user_id = %user_id,
                                "retention GC failed to revoke residual sessions for purged user"
                            );
                        }
                    }

                    if !session_ids_to_blacklist.is_empty()
                        && let Some(ref token_store) = self.token_store
                        && let Err(e) = blacklist_sessions(
                            token_store.clone(),
                            &session_ids_to_blacklist,
                            SESSION_BLACKLIST_TTL,
                        )
                        .await
                    {
                        error!(
                            error = %e,
                            user_id = %user_id,
                            "retention GC failed to blacklist purged user sessions"
                        );
                    }
                }
                if purged_count > 0 {
                    info!(
                        purged_deleted_users = purged_count,
                        "retention GC permanently anonymized grace-period-elapsed accounts"
                    );
                }
            }
            Err(e) => {
                error!(error = %e, "retention GC failed to query accounts due for deletion");
            }
        }
    }
}

/// Runs `tick` every `interval` until `shutdown` fires (or its sender is gone).
///
/// The in-flight tick is dropped on shutdown, so a hanging dependency can
/// never hold up process termination; the next start simply repeats the work.
async fn run_periodic<F, Fut>(
    name: &'static str,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
    mut tick: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut ticker = tokio::time::interval(interval);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                info!(worker = name, "received shutdown signal; stopping");
                break;
            }
            _ = ticker.tick() => {
                tokio::select! {
                    () = tick() => {}
                    _ = shutdown.changed() => {
                        info!(worker = name, "shutdown requested during a tick; cancelling it");
                        break;
                    }
                }
            }
        }
    }
}

/// Awaits a background worker task and reports whether it ended cleanly.
///
/// A panicked or cancelled worker is logged instead of silently discarded.
pub async fn join_worker(name: &'static str, handle: tokio::task::JoinHandle<()>) -> bool {
    match handle.await {
        Ok(()) => true,
        Err(e) => {
            error!(worker = name, error = %e, "background worker terminated abnormally");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{OutboundMail, deliver_mail_with_backoff, join_worker, run_periodic};
    use crate::domain::value_objects::EmailAddress;
    use crate::ports::errors::PortError;
    use crate::ports::services::MailProvider;
    use async_trait::async_trait;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::watch;

    /// Mail provider that replays a scripted sequence of outcomes.
    struct ScriptedMail {
        outcomes: Mutex<VecDeque<Result<(), PortError>>>,
        calls: AtomicUsize,
    }

    impl ScriptedMail {
        fn new(outcomes: Vec<Result<(), PortError>>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into()),
                calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl MailProvider for ScriptedMail {
        async fn send_email(
            &self,
            _to: &EmailAddress,
            _subject: &str,
            _text: &str,
            _html: &str,
        ) -> Result<(), PortError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcomes
                .lock()
                .map_err(|e| PortError::database(e.to_string()))?
                .pop_front()
                .unwrap_or(Ok(()))
        }
    }

    fn outbound() -> Result<OutboundMail, Box<dyn std::error::Error>> {
        Ok(OutboundMail {
            to: EmailAddress::parse("rcpt@example.com")?,
            subject: "s".to_owned(),
            text: "t".to_owned(),
            html: "h".to_owned(),
            kind: "test",
        })
    }

    const FAST: [Duration; 2] = [Duration::from_millis(1), Duration::from_millis(1)];

    fn transient() -> PortError {
        PortError::external_service("mail", "upstream 503", None)
    }

    #[tokio::test]
    async fn transient_mail_failures_are_retried_until_success()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = ScriptedMail::new(vec![Err(transient()), Err(transient()), Ok(())]);
        deliver_mail_with_backoff(&provider, &outbound()?, &FAST).await;
        assert_eq!(provider.calls.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[tokio::test]
    async fn mail_retries_are_bounded() -> Result<(), Box<dyn std::error::Error>> {
        let provider = ScriptedMail::new(vec![
            Err(transient()),
            Err(transient()),
            Err(transient()),
            Err(transient()),
        ]);
        deliver_mail_with_backoff(&provider, &outbound()?, &FAST).await;
        assert_eq!(
            provider.calls.load(Ordering::SeqCst),
            3,
            "1 attempt + 2 retries"
        );
        Ok(())
    }

    #[tokio::test]
    async fn non_transient_mail_errors_are_not_retried() -> Result<(), Box<dyn std::error::Error>> {
        let provider = ScriptedMail::new(vec![Err(PortError::database("local failure"))]);
        deliver_mail_with_backoff(&provider, &outbound()?, &FAST).await;
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    /// A tick that hangs (e.g. DB acquire wait) must not delay shutdown.
    #[tokio::test]
    async fn periodic_worker_stops_promptly_while_a_tick_is_hanging() {
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = tokio::spawn(run_periodic(
            "test",
            Duration::from_millis(10),
            stop_rx,
            || async { std::future::pending::<()>().await },
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(stop_tx.send(true).is_ok());
        let stopped = tokio::time::timeout(Duration::from_secs(1), handle).await;
        assert!(stopped.is_ok(), "worker kept waiting on the hanging tick");
    }

    #[tokio::test]
    async fn join_worker_reports_clean_exit() {
        assert!(join_worker("ok", tokio::spawn(async {})).await);
    }

    #[tokio::test]
    async fn join_worker_reports_panicked_worker() {
        #[allow(clippy::panic)]
        let handle = tokio::spawn(async { panic!("worker crashed") });
        assert!(!join_worker("panicky", handle).await);
    }
}
