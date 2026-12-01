//! Integration tests for F12: `wadm` and `wadm korgan` CLI binary behavior using isolated `TempDir`s.

use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn wadm_bin() -> &'static str {
    env!("CARGO_BIN_EXE_wadm")
}

#[test]
fn top_level_version_help_and_unknown_flag_behavior() {
    let ver = Command::new(wadm_bin())
        .arg("--version")
        .output()
        .expect("run wadm --version");
    assert!(ver.status.success());
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_out.contains(env!("CARGO_PKG_VERSION")),
        "unexpected version output: {ver_out}"
    );

    let help = Command::new(wadm_bin())
        .arg("--help")
        .output()
        .expect("run wadm --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_out.contains("korgan"),
        "help missing korgan: {help_out}"
    );

    let unknown = Command::new(wadm_bin())
        .arg("--unknown-flag-e2e")
        .output()
        .expect("run wadm --unknown-flag-e2e");
    assert!(!unknown.status.success());
    let unknown_err = String::from_utf8_lossy(&unknown.stderr);
    assert!(
        !unknown_err.contains("panicked at"),
        "CLI panicked on unknown flag: {unknown_err}"
    );
}

#[test]
fn korgan_cli_help_and_unknown_subcommand() {
    let help = Command::new(wadm_bin())
        .args(["korgan", "--help"])
        .output()
        .expect("run wadm korgan --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    for expected in ["status", "bootstrap", "audit", "user"] {
        assert!(
            help_out.contains(expected),
            "korgan help missing '{expected}': {help_out}"
        );
    }

    let unknown = Command::new(wadm_bin())
        .args(["korgan", "unknown-subcmd-e2e"])
        .output()
        .expect("run wadm korgan unknown-subcmd-e2e");
    assert!(!unknown.status.success());
    let err = String::from_utf8_lossy(&unknown.stderr);
    assert!(!err.contains("panicked at"), "CLI panicked: {err}");
}

#[test]
fn korgan_cli_bootstrap_status_audit_verify_and_unlock_lifecycle() {
    let dir = TempDir::new().expect("create tempdir");
    let nested_data_dir = dir.path().join("nested").join("korgan_data");

    // 1. Invalid email & short password fail cleanly
    let bad_email = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args([
            "korgan",
            "bootstrap",
            "--email",
            "not-an-email",
            "--password",
            "StrongPassword123!",
        ])
        .output()
        .expect("run bad email bootstrap");
    assert!(!bad_email.status.success());

    let bad_pw = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args([
            "korgan",
            "bootstrap",
            "--email",
            "cli-admin@example.com",
            "--password",
            "short7!",
        ])
        .output()
        .expect("run short password bootstrap");
    assert!(!bad_pw.status.success());

    // 2. Valid bootstrap creates nested WADM_DATA_DIR and succeeds
    let ok_boot = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args([
            "korgan",
            "bootstrap",
            "--email",
            "cli-admin@example.com",
            "--password",
            "StrongPassword123!",
            "--username",
            "cli_admin",
        ])
        .output()
        .expect("run valid bootstrap");
    assert!(
        ok_boot.status.success(),
        "bootstrap failed: stderr={}",
        String::from_utf8_lossy(&ok_boot.stderr)
    );
    assert!(nested_data_dir.join("korgan.db").exists());

    // 3. Duplicate bootstrap fails non-zero
    let dup_boot = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args([
            "korgan",
            "bootstrap",
            "--email",
            "other@example.com",
            "--password",
            "StrongPassword123!",
        ])
        .output()
        .expect("run duplicate bootstrap");
    assert!(!dup_boot.status.success());

    // 4. `wadm korgan status` outputs JSON with sqlite & bootstrapped=true
    let status = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args(["korgan", "status"])
        .output()
        .expect("run wadm korgan status");
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_json: Value =
        serde_json::from_slice(&status.stdout).expect("parse status stdout JSON");
    assert_eq!(status_json["backend_mode"], "sqlite");
    assert_eq!(status_json["bootstrapped"], true);
    assert_eq!(status_json["ready"], true);

    // 5. `wadm korgan audit verify` & `verify-audit` succeed
    let verify = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args(["korgan", "audit", "verify"])
        .output()
        .expect("run audit verify");
    assert!(verify.status.success());

    let verify_alias = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args(["korgan", "verify-audit"])
        .output()
        .expect("run verify-audit");
    assert!(verify_alias.status.success());

    // 6. `wadm korgan user unlock` fails on nonexistent user and succeeds on existing user
    let unlock_missing = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args(["korgan", "user", "unlock", "--email", "nobody@example.com"])
        .output()
        .expect("run unlock missing");
    assert!(!unlock_missing.status.success());

    let unlock_ok = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args([
            "korgan",
            "user",
            "unlock",
            "--email",
            "cli-admin@example.com",
        ])
        .output()
        .expect("run unlock existing");
    assert!(unlock_ok.status.success());

    let unlock_alias = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", &nested_data_dir)
        .args(["korgan", "unlock-user", "--email", "cli-admin@example.com"])
        .output()
        .expect("run unlock-user alias");
    assert!(unlock_alias.status.success());

    // 7. Unwritable WADM_DATA_DIR fails cleanly without panic
    let unwritable = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", "/proc/invalid_wadm_dir/cannot_create")
        .args(["korgan", "audit", "verify"])
        .output()
        .expect("run audit verify with unwritable dir");
    assert!(!unwritable.status.success());
    let unwritable_err = String::from_utf8_lossy(&unwritable.stderr);
    assert!(!unwritable_err.contains("panicked at"));
}

#[test]
fn korgan_cli_bootstrap_username_conflict_is_atomic() {
    let dir = TempDir::new().expect("create tempdir");

    // Seed a regular user claiming "taken_cli_user" before initial bootstrap
    let rt = tokio::runtime::Runtime::new().expect("create tokio runtime");
    rt.block_on(async {
        let runtime = wadm::korgan::KorganRuntime::start_with_data_dir(dir.path().to_path_buf())
            .await
            .expect("start KorganRuntime");
        let email = ::korgan::domain::value_objects::EmailAddress::parse("regular-cli@example.com")
            .expect("email");
        let username =
            ::korgan::domain::value_objects::Username::new("taken_cli_user").expect("username");
        let hash = runtime
            .state()
            .password_hasher
            .hash_password(
                &::korgan::domain::value_objects::RawPassword::new("StrongPassword123!")
                    .expect("pw"),
            )
            .await
            .expect("hash pw");
        let mut user = ::korgan::domain::entities::User::with_password(email, Some(username), hash);
        user.verify_email(chrono::Utc::now());
        runtime
            .state()
            .user_repo()
            .create(&user)
            .await
            .expect("seed regular user");
        runtime.shutdown().await;
    });

    // 1. Bootstrap with colliding username must fail non-zero and NOT commit a superadmin
    let conflict = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", dir.path())
        .args([
            "korgan",
            "bootstrap",
            "--email",
            "cli-super@example.com",
            "--password",
            "StrongPassword123!",
            "--username",
            "taken_cli_user",
        ])
        .output()
        .expect("run colliding username cli bootstrap");
    assert!(
        !conflict.status.success(),
        "colliding username bootstrap should fail"
    );

    let status_after_conflict = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", dir.path())
        .args(["korgan", "status"])
        .output()
        .expect("run status after conflict");
    assert!(status_after_conflict.status.success());
    let status_json: Value =
        serde_json::from_slice(&status_after_conflict.stdout).expect("parse status json");
    assert_eq!(status_json["has_admin_user"], false);
    assert_eq!(status_json["user_count"], 1);

    // 2. Retry with a fresh username must succeed cleanly
    let ok = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", dir.path())
        .args([
            "korgan",
            "bootstrap",
            "--email",
            "cli-super@example.com",
            "--password",
            "StrongPassword123!",
            "--username",
            "fresh_cli_user",
        ])
        .output()
        .expect("run clean cli bootstrap");
    assert!(
        ok.status.success(),
        "retry bootstrap failed: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let status_after_ok = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", dir.path())
        .args(["korgan", "status"])
        .output()
        .expect("run status after ok");
    assert!(status_after_ok.status.success());
    let ok_json: Value =
        serde_json::from_slice(&status_after_ok.stdout).expect("parse ok status json");
    assert_eq!(ok_json["has_admin_user"], true);
    assert_eq!(ok_json["user_count"], 2);
}

#[test]
fn korgan_cli_concurrent_bootstrap_processes_allow_strictly_one() {
    let dir = TempDir::new().expect("create tempdir");
    // Pre-initialize schema & keys once so the 4 OS processes race strictly on bootstrap
    // rather than first-run keyfile creation.
    let pre_status = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", dir.path())
        .args(["korgan", "status"])
        .output()
        .expect("pre-init korgan status");
    assert!(
        pre_status.status.success(),
        "pre-init status failed: {}",
        String::from_utf8_lossy(&pre_status.stderr)
    );

    let barrier = std::sync::Barrier::new(4);
    let results: Vec<(bool, String)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(4);
        for idx in 0..4usize {
            let b = &barrier;
            let data_dir = dir.path();
            handles.push(s.spawn(move || {
                b.wait();
                let out = Command::new(wadm_bin())
                    .env("WADM_DATA_DIR", data_dir)
                    .args([
                        "korgan",
                        "bootstrap",
                        "--email",
                        &format!("cli-race-{idx}@example.com"),
                        "--password",
                        "StrongPassword123!",
                        "--username",
                        &format!("cli_race_{idx}"),
                    ])
                    .output()
                    .expect("run concurrent cli bootstrap");
                (
                    out.status.success(),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                )
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("join thread"))
            .collect()
    });

    let successes = results.iter().filter(|(ok, _)| *ok).count();
    let failures = results.iter().filter(|(ok, _)| !*ok).count();
    for (_, stderr) in &results {
        assert!(!stderr.contains("panicked at"), "CLI panicked: {stderr}");
    }
    assert_eq!(successes, 1, "expected 1 CLI winner, got {results:?}");
    assert_eq!(failures, 3, "expected 3 CLI losers, got {results:?}");

    let status = Command::new(wadm_bin())
        .env("WADM_DATA_DIR", dir.path())
        .args(["korgan", "status"])
        .output()
        .expect("run final status");
    assert!(status.status.success());
    let status_json: Value = serde_json::from_slice(&status.stdout).expect("parse status");
    assert_eq!(status_json["has_admin_user"], true);
    assert_eq!(status_json["user_count"], 1);
}
