//! Integration parity test suite for Korgan's embedded SQLite repositories,
//! `SqliteUnitOfWork`, SHA-256 hash-chained `audit_logs`, `audit_outbox`,
//! `RetentionGcWorker`, `PasskeyRepository`, and `OAuthAccountRepository`.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use smallvec::smallvec;
use sqlx::SqlitePool;
use tokio::sync::mpsc;
use uuid::Uuid;

use korgan::adapters::outbound::memory::InMemoryTokenStore;
use korgan::adapters::outbound::sqlite::{
    SqliteAuditLogRepository, SqliteDb, SqliteOAuthAccountRepository, SqlitePasskeyRepository,
    SqliteReadinessProbe, SqliteSessionRepository, SqliteUnitOfWork, SqliteUserRepository,
    build_sqlite_pool, run_sqlite_migrations,
};
use korgan::application::error::AppError;
use korgan::application::unit_of_work::UnitOfWork;
use korgan::application::use_cases::admin::{AuditVerificationResult, VerifyAuditChainUseCase};
use korgan::application::workers::{EventBus, RetentionGcWorker};
use korgan::domain::entities::{
    AccountStatus, AuditEventStatus, AuditLog, OAuthAccount, OAuthProvider, Passkey, Session, User,
    UserMfa, UserRole,
};
use korgan::domain::value_objects::{EmailAddress, PasswordHash, RequestId, UserId, Username};
use korgan::ports::cache::{ReadinessProbe, TokenStore};
use korgan::ports::errors::PortError;
use korgan::ports::repositories::{
    AuditLogRepository, AuditOutbox, OAuthAccountRepository, PasskeyRepository, SessionRepository,
    UserRepository,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempSqliteDb {
    dir: PathBuf,
    pool: SqlitePool,
    db: SqliteDb,
}

impl TempSqliteDb {
    async fn create() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("korgan_sqlite_test_{}", Uuid::now_v7()));
        let db_path = dir.join("korgan_test.db");
        let pool = build_sqlite_pool(&db_path, 8, Duration::from_secs(5)).await?;
        run_sqlite_migrations(&pool).await?;
        let db = SqliteDb::new(pool.clone());
        Ok(Self { dir, pool, db })
    }

    fn users(&self) -> SqliteUserRepository {
        SqliteUserRepository::new(self.db.clone())
    }

    fn sessions(&self) -> SqliteSessionRepository {
        SqliteSessionRepository::new(self.db.clone())
    }

    fn audit(&self) -> SqliteAuditLogRepository {
        SqliteAuditLogRepository::new(self.db.clone())
    }

    fn oauth(&self) -> SqliteOAuthAccountRepository {
        SqliteOAuthAccountRepository::new(self.db.clone())
    }

    fn passkeys(&self) -> SqlitePasskeyRepository {
        SqlitePasskeyRepository::new(self.db.clone())
    }

    fn uow(&self) -> SqliteUnitOfWork {
        SqliteUnitOfWork::new(self.db.clone())
    }
}

impl Drop for TempSqliteDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn make_active_user(
    email: &str,
    username: Option<&str>,
) -> Result<User, Box<dyn std::error::Error>> {
    let email_vo = EmailAddress::parse(email)?;
    let username_vo = username.map(Username::new).transpose()?;
    let hash =
        PasswordHash::new("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNo")?;
    let mut user = User::new(email_vo, username_vo, Some(hash));
    user.verify_email(Utc::now());
    Ok(user)
}

#[tokio::test]
async fn migrations_are_idempotent_and_readiness_probe_passes() -> TestResult {
    let ctx = TempSqliteDb::create().await?;
    // Second migration run must be a clean no-op.
    run_sqlite_migrations(&ctx.pool).await?;

    let probe = SqliteReadinessProbe::new(ctx.pool.clone());
    probe.check().await.map_err(|e| e.to_string())?;

    for table in [
        "users",
        "password_history",
        "sessions",
        "user_mfa",
        "audit_logs",
        "oauth_accounts",
        "passkeys",
        "audit_outbox",
    ] {
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(table)
        .fetch_one(&ctx.pool)
        .await?;
        assert_eq!(exists, 1, "missing table {table}");
    }
    Ok(())
}

#[tokio::test]
async fn users_citext_case_insensitivity_and_password_mfa_ops() -> TestResult {
    let ctx = TempSqliteDb::create().await?;
    let users = ctx.users();

    assert!(!users.has_admin_user().await?);
    let mut user = make_active_user("Alice@Example.COM", Some("Alice_One"))?;
    user.role = UserRole::Admin;
    users.create(&user).await?;
    assert!(users.has_admin_user().await?);

    // Case-insensitive lookup and uniqueness enforcement (`COLLATE NOCASE`).
    let found_email = users
        .find_by_email(&EmailAddress::parse("alice@example.com")?)
        .await?;
    assert_eq!(found_email.as_ref().map(|u| u.id), Some(user.id));

    let found_uname = users.find_by_username(&Username::new("ALICE_ONE")?).await?;
    assert_eq!(found_uname.as_ref().map(|u| u.id), Some(user.id));

    let dup_uname = make_active_user("other@example.com", Some("alice_one"))?;
    assert!(matches!(
        users.create(&dup_uname).await,
        Err(PortError::Conflict { .. })
    ));

    // update_password + history pruning
    let h1 =
        PasswordHash::new("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0MQ$aGFzaGhhc2hoYXNoMQ")?;
    let h2 =
        PasswordHash::new("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0Mg$aGFzaGhhc2hoYXNoMg")?;
    let h3 =
        PasswordHash::new("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0Mw$aGFzaGhhc2hoYXNoMw")?;
    users.update_password(&user.id, &h1, 2).await?;
    users.update_password(&user.id, &h2, 2).await?;
    users.update_password(&user.id, &h3, 2).await?;
    let history = users.get_password_history(&user.id, 10).await?;
    assert_eq!(history.len(), 2);
    assert_eq!(history.first(), Some(&h3));
    assert_eq!(history.get(1), Some(&h2));

    // rehash_password CAS without touching history
    let h4 =
        PasswordHash::new("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0NA$aGFzaGhhc2hoYXNoNA")?;
    assert!(!users.rehash_password(&user.id, &h1, &h4).await?);
    assert!(users.rehash_password(&user.id, &h3, &h4).await?);
    assert_eq!(users.get_password_history(&user.id, 10).await?.len(), 2);

    // MFA enrollment, verified factor protection, backup code consumption, and disable
    let pending_mfa = UserMfa::new(user.id, vec![1, 2, 3], [7u8; 12], vec!["b1".to_owned()]);
    users.save_mfa(&pending_mfa).await?;
    let mut verified_mfa = UserMfa::new(
        user.id,
        vec![4, 5, 6],
        [9u8; 12],
        vec!["codehash1".to_owned(), "codehash2".to_owned()],
    );
    verified_mfa.verified_at = Some(Utc::now());
    users.enable_mfa(&verified_mfa).await?;

    // Must never overwrite an already-verified factor.
    let overwrite = UserMfa::new(user.id, vec![9, 9], [1u8; 12], vec![]);
    assert!(matches!(
        users.save_mfa(&overwrite).await,
        Err(PortError::Conflict { .. })
    ));
    assert!(matches!(
        users.enable_mfa(&overwrite).await,
        Err(PortError::Conflict { .. })
    ));

    assert!(!users.consume_backup_code(&user.id, "wrong").await?);
    assert!(users.consume_backup_code(&user.id, "codehash1").await?);
    assert!(!users.consume_backup_code(&user.id, "codehash1").await?);

    users.delete_mfa(&user.id).await?;
    assert!(users.find_mfa(&user.id).await?.is_none());

    // Atomic failed login lockout & reset
    let now = Utc::now();
    let lock_until = now + ChronoDuration::minutes(15);
    let (a1, l1) = users
        .record_failed_login_atomic(&user.id, 2, lock_until, now)
        .await?;
    assert_eq!(a1, 1);
    assert!(l1.is_none());
    let (a2, l2) = users
        .record_failed_login_atomic(&user.id, 2, lock_until, now)
        .await?;
    assert_eq!(a2, 2);
    assert!(l2.is_some());

    users.reset_failed_logins(&user.id, now).await?;
    let reloaded = users.find_by_id(&user.id).await?;
    assert_eq!(reloaded.as_ref().map(|u| u.failed_login_attempts), Some(0));
    assert_eq!(reloaded.and_then(|u| u.locked_until), None);

    Ok(())
}

#[tokio::test]
async fn unit_of_work_commits_rolls_back_and_handles_cancellation() -> TestResult {
    let ctx = TempSqliteDb::create().await?;
    let users = Arc::new(ctx.users());
    let audit = Arc::new(ctx.audit());
    let uow = Arc::new(ctx.uow());

    let (tx, _rx) = mpsc::channel(16);
    let bus = EventBus::from_sender(tx)
        .with_audit_outbox(audit.clone())
        .with_unit_of_work(uow.clone());

    // 1. Atomic commit of user + outbox row
    let u1 = make_active_user("uow1@example.com", None)?;
    let entry1 = AuditLog::new(
        Some(u1.id),
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        None,
        RequestId::new(),
        "register",
        AuditEventStatus::Success,
        serde_json::json!({"ok": true}),
    );
    let u1_clone = u1.clone();
    let users_c = users.clone();
    bus.audited(
        async move { users_c.create(&u1_clone).await.map_err(AppError::from) },
        entry1,
    )
    .await?;
    assert!(users.find_by_id(&u1.id).await?.is_some());
    assert_eq!(audit.pending().await?, 1);

    // 2. Rollback on inner error
    let u2 = make_active_user("uow2@example.com", None)?;
    let entry2 = AuditLog::new(
        Some(u2.id),
        None,
        None,
        RequestId::new(),
        "register",
        AuditEventStatus::Success,
        serde_json::json!({}),
    );
    let u2_clone = u2.clone();
    let users_c2 = users.clone();
    let res: Result<(), AppError> = bus
        .audited(
            async move {
                users_c2.create(&u2_clone).await.map_err(AppError::from)?;
                Err(AppError::Conflict)
            },
            entry2,
        )
        .await;
    assert!(res.is_err());
    assert!(users.find_by_id(&u2.id).await?.is_none());
    assert_eq!(audit.pending().await?, 1);

    // 3. Cancellation drop-rollback
    let u3 = make_active_user("uow3@example.com", None)?;
    let u3_clone = u3.clone();
    let users_c3 = users.clone();
    let uow_c3 = uow.clone();
    let fut = uow_c3.run(Box::pin(async move {
        users_c3.create(&u3_clone).await.map_err(AppError::from)?;
        tokio::time::sleep(Duration::from_secs(10)).await;
        Ok(())
    }));
    let timed_out = tokio::time::timeout(Duration::from_millis(25), fut).await;
    assert!(timed_out.is_err());
    assert!(users.find_by_id(&u3.id).await?.is_none());

    // 4. Nested UnitOfWork joins outer transaction cleanly
    let u4 = make_active_user("uow4@example.com", None)?;
    let u4_clone = u4.clone();
    let users_c4 = users.clone();
    let uow_nested = uow.clone();
    uow.run(Box::pin(async move {
        uow_nested
            .run(Box::pin(async move {
                users_c4.create(&u4_clone).await.map_err(AppError::from)
            }))
            .await
    }))
    .await?;
    assert!(users.find_by_id(&u4.id).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn concurrent_writes_complete_without_sqlite_busy() -> TestResult {
    let ctx = Arc::new(TempSqliteDb::create().await?);
    let mut handles = Vec::with_capacity(20);

    for i in 0..20 {
        let c = Arc::clone(&ctx);
        handles.push(tokio::spawn(async move {
            let user =
                make_active_user(&format!("conc{i}@example.com"), Some(&format!("user_{i}")))
                    .map_err(|e| PortError::database(e.to_string()))?;
            c.users().create(&user).await?;
            let mut log = AuditLog::new(
                Some(user.id),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                None,
                RequestId::new(),
                "concurrent_op",
                AuditEventStatus::Success,
                serde_json::json!({"index": i}),
            );
            c.audit().append_and_chain(&mut log).await?;
            Ok::<(), PortError>(())
        }));
    }

    for h in handles {
        h.await??;
    }

    assert_eq!(ctx.users().count_all().await?, 20);
    assert_eq!(ctx.audit().count_all().await?, 20);

    let verify = VerifyAuditChainUseCase::new(Arc::new(ctx.audit()));
    let result = verify.execute().await?;
    assert_eq!(
        result,
        AuditVerificationResult::Valid { verified_count: 20 }
    );

    Ok(())
}

#[tokio::test]
async fn audit_immutability_triggers_and_outbox_quarantine() -> TestResult {
    let ctx = TempSqliteDb::create().await?;
    let audit = ctx.audit();

    let mut entry = AuditLog::new(
        None,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Some("test-agent".to_owned()),
        RequestId::new(),
        "login_success",
        AuditEventStatus::Success,
        serde_json::json!({"a": 1, "b": "two"}),
    );
    audit.append_and_chain(&mut entry).await?;

    // Immutability triggers must abort UPDATE and DELETE.
    let update_res = sqlx::query("UPDATE audit_logs SET event_type = 'tampered' WHERE id = ?1")
        .bind(entry.id.to_string())
        .execute(&ctx.pool)
        .await;
    assert!(update_res.is_err());

    let delete_res = sqlx::query("DELETE FROM audit_logs WHERE id = ?1")
        .bind(entry.id.to_string())
        .execute(&ctx.pool)
        .await;
    assert!(delete_res.is_err());

    // Malformed outbox row is quarantined and never blocks subsequent valid rows.
    sqlx::query("INSERT INTO audit_outbox (payload, enqueued_at) VALUES (?1, ?2)")
        .bind("{not-valid-json")
        .bind(Utc::now().timestamp_micros())
        .execute(&ctx.pool)
        .await?;

    let valid_queued = AuditLog::new(
        None,
        None,
        None,
        RequestId::new(),
        "register",
        AuditEventStatus::Success,
        serde_json::json!({"queued": true}),
    );
    audit.enqueue(&valid_queued).await?;
    assert_eq!(audit.pending().await?, 2);

    let drained = audit.drain(10).await?;
    assert_eq!(drained, 1);
    assert_eq!(audit.pending().await?, 0);

    let quarantined: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_outbox WHERE quarantined_at IS NOT NULL")
            .fetch_one(&ctx.pool)
            .await?;
    assert_eq!(quarantined, 1);

    let verify = VerifyAuditChainUseCase::new(Arc::new(audit));
    assert_eq!(
        verify.execute().await?,
        AuditVerificationResult::Valid { verified_count: 2 }
    );

    Ok(())
}

#[tokio::test]
async fn retention_gc_purges_unverified_and_anonymizes_deleted_users_preserving_audit() -> TestResult
{
    let ctx = TempSqliteDb::create().await?;
    let users = Arc::new(ctx.users());
    let sessions = Arc::new(ctx.sessions());
    let audit = ctx.audit();
    let passkeys = ctx.passkeys();
    let oauth = ctx.oauth();
    let token_store = Arc::new(InMemoryTokenStore::new());

    // 1. Stale unverified user (created 10 days ago) vs fresh unverified user
    let mut stale_unverified = User::new(EmailAddress::parse("stale@example.com")?, None, None);
    stale_unverified.created_at = Utc::now() - ChronoDuration::days(10);
    users.create(&stale_unverified).await?;

    let fresh_unverified = User::new(EmailAddress::parse("fresh@example.com")?, None, None);
    users.create(&fresh_unverified).await?;

    // 2. Due pending_deletion user with active session, MFA, passkey, OAuth, password history, and audit log
    let mut due_user = make_active_user("due@example.com", Some("due_user"))?;
    users.create(&due_user).await?;

    let mut mfa = UserMfa::new(due_user.id, vec![1, 2], [5u8; 12], vec!["bh".to_owned()]);
    mfa.verified_at = Some(Utc::now());
    users.enable_mfa(&mfa).await?;

    let sess = Session::new(
        due_user.id,
        "refresh_hash_due".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some("UA".to_owned()),
        Some("Laptop".to_owned()),
        ChronoDuration::hours(24),
    )
    .with_amr(smallvec![std::borrow::Cow::Borrowed("pwd")]);
    sessions.create(&sess).await?;

    let pk = Passkey::new(
        due_user.id,
        vec![10, 20, 30],
        serde_json::json!({"cred": {"counter": 0}}),
        "Key",
    );
    passkeys.save(&pk).await?;

    let oa = OAuthAccount::new(due_user.id, OAuthProvider::Google, "google-sub-1");
    oauth.create(&oa).await?;

    let mut audit_entry = AuditLog::new(
        Some(due_user.id),
        None,
        None,
        RequestId::new(),
        "account_deletion_scheduled",
        AuditEventStatus::Success,
        serde_json::json!({}),
    );
    audit.append_and_chain(&mut audit_entry).await?;

    // Schedule deletion in the past so it is immediately due
    let past = Utc::now() - ChronoDuration::minutes(5);
    assert!(
        users
            .schedule_deletion(&due_user.id, past, Utc::now())
            .await?
    );
    // cancel_deletion must return false once grace period has elapsed
    assert!(!users.cancel_deletion(&due_user.id, Utc::now()).await?);

    // Run RetentionGcWorker::purge_once()
    let gc = RetentionGcWorker::new(
        sessions.clone(),
        users.clone(),
        Duration::from_secs(60),
        100,
        Duration::from_secs(7 * 24 * 3600),
    )
    .with_token_store(token_store.clone());
    gc.purge_once().await;

    // Stale unverified was purged; fresh unverified remains.
    assert!(users.find_by_id(&stale_unverified.id).await?.is_none());
    assert!(users.find_by_id(&fresh_unverified.id).await?.is_some());

    // Due user is deactivated + anonymized; all auth/PII rows purged; session blacklisted; audit preserved.
    let reloaded = users.find_by_id(&due_user.id).await?;
    due_user = reloaded.ok_or("expected anonymized user row to remain")?;
    assert_eq!(due_user.status, AccountStatus::Deactivated);
    assert!(due_user.email.as_str().ends_with("@anonymized.invalid"));
    assert!(due_user.username.is_none());
    assert!(due_user.password_hash.is_none());
    assert!(!due_user.mfa_enabled);
    assert!(sessions.find_by_id(&sess.id).await?.is_none());
    assert!(users.find_mfa(&due_user.id).await?.is_none());
    assert!(passkeys.list_by_user_id(&due_user.id).await?.is_empty());
    assert!(oauth.list_by_user_id(&due_user.id).await?.is_empty());
    assert!(
        token_store
            .get_token(&format!("blacklist:session:{}", sess.id))
            .await?
            .is_some()
    );
    assert_eq!(audit.list_by_user_id(&due_user.id, 10, 0).await?.len(), 1);

    Ok(())
}

#[tokio::test]
async fn sessions_oauth_and_passkey_counter_replay_parity() -> TestResult {
    let ctx = TempSqliteDb::create().await?;
    let users = ctx.users();
    let sessions = ctx.sessions();
    let oauth = ctx.oauth();
    let passkeys = ctx.passkeys();

    // OAuth atomic user creation + linking
    let oauth_user = make_active_user("oauth@example.com", None)?;
    let oa = OAuthAccount::new(oauth_user.id, OAuthProvider::GitHub, "gh-123");
    oauth.link_oauth_account(Some(&oauth_user), &oa).await?;
    assert!(
        oauth
            .find_by_provider_and_id(OAuthProvider::GitHub, "gh-123")
            .await?
            .is_some()
    );
    // Duplicate provider link fails with Conflict
    let oa_dup = OAuthAccount::new(oauth_user.id, OAuthProvider::GitHub, "gh-123");
    assert!(matches!(
        oauth.create(&oa_dup).await,
        Err(PortError::Conflict { .. })
    ));

    // Session create, rotate_atomic, replay/family revocation, and purge_expired
    let s1 = Session::new(
        oauth_user.id,
        "hash_1".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some("Browser".to_owned()),
        Some("Desktop".to_owned()),
        ChronoDuration::hours(1),
    )
    .with_amr(smallvec![std::borrow::Cow::Borrowed("oauth")]);
    sessions.create(&s1).await?;
    assert_eq!(sessions.count_active().await?, 1);

    let mut s1_mut = s1.clone();
    let s2 = s1_mut.rotate(
        "hash_2".to_owned(),
        ChronoDuration::hours(1),
        Utc::now(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
    );
    let old_opt = sessions.rotate_atomic("hash_1", &s2).await?;
    assert_eq!(old_opt.as_ref().map(|s| s.id), Some(s1.id));
    // Replaying old token returns None
    assert!(sessions.rotate_atomic("hash_1", &s2).await?.is_none());

    let revoked_family = sessions
        .revoke_family(&s1.token_family_id, "token_reuse_detected")
        .await?;
    assert_eq!(revoked_family.len(), 2);
    assert_eq!(sessions.count_active().await?, 0);

    // Passkey counter monotonicity / replay rejection
    let pk = Passkey::new(
        oauth_user.id,
        vec![1, 2, 3, 4],
        serde_json::json!({"cred": {"counter": 5}}),
        "YubiKey",
    );
    passkeys.save(&pk).await?;
    assert!(
        passkeys
            .find_by_credential_id(&[1, 2, 3, 4])
            .await?
            .is_some()
    );

    // Equal or lower counter (>0) must be rejected with Conflict
    let replay_json = serde_json::json!({"cred": {"counter": 5}});
    assert!(matches!(
        passkeys
            .update_credential_state(&pk.id, &replay_json, Utc::now())
            .await,
        Err(PortError::Conflict { .. })
    ));

    // Strictly higher counter succeeds
    let next_json = serde_json::json!({"cred": {"counter": 6}});
    passkeys
        .update_credential_state(&pk.id, &next_json, Utc::now())
        .await?;

    assert!(
        !passkeys
            .delete_by_id_and_user_id(&pk.id, &UserId::new())
            .await?
    );
    assert!(
        passkeys
            .delete_by_id_and_user_id(&pk.id, &oauth_user.id)
            .await?
    );
    assert!(users.find_by_id(&oauth_user.id).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn single_superadmin_partial_unique_index_enforces_exclusivity() -> TestResult {
    let ctx = TempSqliteDb::create().await?;
    let users = ctx.users();

    // 1. First superadmin succeeds
    let mut sa1 = make_active_user("sa1@example.com", Some("superadmin_one"))?;
    sa1.role = UserRole::Superadmin;
    users.create(&sa1).await?;

    // 2. Second superadmin with distinct email and username is rejected at DB level
    let mut sa2 = make_active_user("sa2@example.com", Some("superadmin_two"))?;
    sa2.role = UserRole::Superadmin;
    assert!(
        matches!(users.create(&sa2).await, Err(PortError::Conflict { .. })),
        "partial unique index idx_users_single_superadmin must reject second superadmin"
    );
    assert_eq!(users.count_all().await?, 1);

    // 3. Multiple Admin and User rows remain allowed
    for i in 0..2 {
        let mut admin = make_active_user(
            &format!("admin_{i}@example.com"),
            Some(&format!("admin_{i}")),
        )?;
        admin.role = UserRole::Admin;
        users.create(&admin).await?;

        let plain = make_active_user(
            &format!("user_{i}@example.com"),
            Some(&format!("plain_{i}")),
        )?;
        users.create(&plain).await?;
    }
    assert_eq!(users.count_all().await?, 5);

    Ok(())
}
