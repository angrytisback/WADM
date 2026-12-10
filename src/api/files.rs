use actix_files::NamedFile;
use actix_multipart::Multipart;
use actix_web::{web, Error, HttpResponse, Responder};
use chrono::{DateTime, Local};
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub struct FileInfo {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: String,
    pub modified_at: String,
}

#[derive(Deserialize)]
pub struct FileRequest {
    pub path: String,
}

#[derive(Deserialize)]
pub struct FileWriteRequest {
    pub path: String,
    pub content: String,
}

#[derive(Deserialize)]
pub struct FileCreateRequest {
    pub path: String,
    pub is_dir: bool,
}

fn get_permissions_string(mode: u32) -> String {
    let mut buf = [b'-'; 9];
    let bits = [
        0o400, 0o200, 0o100, // owner: r, w, x
        0o040, 0o020, 0o010, // group: r, w, x
        0o004, 0o002, 0o001, // other: r, w, x
    ];
    let chars = *b"rwxrwxrwx";
    for i in 0..9 {
        if mode & bits[i] != 0 {
            buf[i] = chars[i];
        }
    }
    std::str::from_utf8(&buf).unwrap_or("---------").to_owned()
}

const SHELL_STARTUP_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".xinitrc",
    ".xprofile",
];

fn validate_and_sanitize_path(path_str: &str, allow_write: bool) -> Result<PathBuf, &'static str> {
    if path_str.trim().is_empty() {
        return Err("Path cannot be empty");
    }
    if path_str.contains('\0') {
        return Err("Path contains null byte");
    }

    let p = Path::new(path_str);
    // Explicitly reject relative traversal tokens
    for component in p.components() {
        if let std::path::Component::ParentDir = component {
            return Err("Path traversal '..' is forbidden");
        }
    }

    let canonical = if p.exists() {
        p.canonicalize().map_err(|_| "Failed to resolve path")?
    } else {
        // For new files/folders, resolve parent
        if let Some(parent) = p.parent() {
            let canonical_parent = if parent.as_os_str().is_empty() {
                std::env::current_dir().map_err(|_| "Failed to get current directory")?
            } else if parent.exists() {
                parent
                    .canonicalize()
                    .map_err(|_| "Failed to resolve parent directory")?
            } else {
                return Err("Parent directory does not exist");
            };

            if let Some(file_name) = p.file_name() {
                canonical_parent.join(file_name)
            } else {
                canonical_parent
            }
        } else {
            return Err("Invalid path hierarchy");
        }
    };

    enforce_path_policy(canonical, allow_write)
}

/// Rebuilds a path from its components so redundant separators and `.` segments
/// disappear. `realpath(3)` is allowed to keep a leading `//` (musl does), and the
/// policy below compares path prefixes, so it must only ever see the normalized form.
fn normalize_components(path: &Path) -> PathBuf {
    path.components().collect()
}

/// File names that hold credentials or secrets wherever they live.
const CREDENTIAL_FILE_NAMES: &[&str] = &[
    ".netrc",
    ".git-credentials",
    ".pgpass",
    ".npmrc",
    ".pypirc",
    ".bash_history",
    ".zsh_history",
    ".mysql_history",
    ".psql_history",
];

/// `(directory, file)` pairs: the file is a credential store when it sits directly
/// inside a directory with that name (for example `~/.aws/credentials`).
const CREDENTIAL_FILES_IN_DIR: &[(&str, &str)] = &[
    (".aws", "credentials"),
    (".docker", "config.json"),
    (".kube", "config"),
];

/// Directory component sequences whose whole subtree is credential material.
const CREDENTIAL_DIR_SEQUENCES: &[&[&str]] = &[&[".gnupg"], &[".config", "gcloud"]];

/// Absolute prefixes holding private keys and VPN/ACME secrets.
const CREDENTIAL_PATH_PREFIXES: &[&str] = &[
    "/etc/wireguard",
    "/etc/letsencrypt/accounts",
    "/etc/pki/tls/private",
];

fn is_credential_store(path: &Path, path_str: &str) -> bool {
    if CREDENTIAL_PATH_PREFIXES
        .iter()
        .any(|p| path_str == *p || path_str.starts_with(&format!("{p}/")))
    {
        return true;
    }
    // OpenSSH host private keys; the `.pub` halves are public by design.
    if path_str.starts_with("/etc/ssh/ssh_host_") && !path_str.ends_with(".pub") {
        return true;
    }
    let comps: Vec<&str> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    if CREDENTIAL_DIR_SEQUENCES
        .iter()
        .any(|seq| comps.windows(seq.len()).any(|w| w == *seq))
    {
        return true;
    }
    let Some(file_name) = comps.last().copied() else {
        return false;
    };
    if CREDENTIAL_FILE_NAMES.contains(&file_name) {
        return true;
    }
    // Let's Encrypt keeps rotated keys as privkey1.pem, privkey2.pem, ...
    if file_name.starts_with("privkey") && file_name.ends_with(".pem") {
        return true;
    }
    comps.len() >= 2
        && CREDENTIAL_FILES_IN_DIR
            .iter()
            .any(|(dir, file)| comps[comps.len() - 2] == *dir && file_name == *file)
}

/// Directories the file API is confined to for non-admin roles.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FileRoots {
    /// `WADM_FILE_ROOTS` is not set: only the denylists apply.
    Unrestricted,
    /// Canonical absolute directories an Operator may reach. An empty list (the
    /// variable was set but nothing in it was usable) locks Operators out.
    Restricted(Vec<PathBuf>),
}

/// Parses a `:`-separated list of absolute directories. Relative, missing and
/// non-directory entries are dropped with a warning; if the value is set but yields
/// no usable root the result is `Restricted(vec![])`, so a typo fails closed.
fn parse_file_roots(raw: Option<&str>) -> FileRoots {
    let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return FileRoots::Unrestricted;
    };
    let roots = raw
        .split(':')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let path = Path::new(entry);
            if !path.is_absolute() {
                log::warn!("WADM_FILE_ROOTS: ignoring relative entry {entry:?}");
                return None;
            }
            match path.canonicalize() {
                Ok(canonical) if canonical.is_dir() => Some(normalize_components(&canonical)),
                _ => {
                    log::warn!(
                        "WADM_FILE_ROOTS: ignoring missing or non-directory entry {entry:?}"
                    );
                    None
                }
            }
        })
        .collect();
    FileRoots::Restricted(roots)
}

/// Roots from `WADM_FILE_ROOTS`, resolved once at first use.
fn configured_file_roots() -> &'static FileRoots {
    static ROOTS: std::sync::OnceLock<FileRoots> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| parse_file_roots(std::env::var("WADM_FILE_ROOTS").ok().as_deref()))
}

/// Confines non-admin callers to the configured roots. `canonical` must already be
/// symlink-resolved so a link inside a root cannot lead out of it. Admins are exempt:
/// they can reach the whole host through the terminal anyway.
fn enforce_file_roots(
    canonical: &Path,
    is_admin: bool,
    roots: &FileRoots,
) -> Result<(), &'static str> {
    if is_admin {
        return Ok(());
    }
    match roots {
        FileRoots::Unrestricted => Ok(()),
        FileRoots::Restricted(list) if list.iter().any(|root| canonical.starts_with(root)) => {
            Ok(())
        }
        FileRoots::Restricted(_) => Err("Path is outside the directories allowed for your role"),
    }
}

fn validate_with_roots(
    path_str: &str,
    allow_write: bool,
    is_admin: bool,
    roots: &FileRoots,
) -> Result<PathBuf, &'static str> {
    let canonical = validate_and_sanitize_path(path_str, allow_write)?;
    enforce_file_roots(&canonical, is_admin, roots)?;
    Ok(canonical)
}

/// Path validation for a request: denylists for everyone, `WADM_FILE_ROOTS`
/// confinement for non-admins.
fn validate_for_user(
    user: &crate::auth::AuthenticatedUser,
    path_str: &str,
    allow_write: bool,
) -> Result<PathBuf, &'static str> {
    validate_with_roots(
        path_str,
        allow_write,
        user.require_admin().is_ok(),
        configured_file_roots(),
    )
}

/// Applies the read/write denylists to an already-resolved path and returns the
/// normalized path on success.
fn enforce_path_policy(canonical: PathBuf, allow_write: bool) -> Result<PathBuf, &'static str> {
    let canonical = normalize_components(&canonical);
    let path_str_clean = canonical.to_string_lossy();

    // Sensitive files denied from reading
    if path_str_clean.starts_with("/etc/shadow")
        || path_str_clean.starts_with("/etc/gshadow")
        || path_str_clean.starts_with("/etc/sudoers")
        || path_str_clean == "/etc/master.passwd"
        || path_str_clean.starts_with("/etc/ssl/private")
        || (path_str_clean.starts_with("/proc/") && path_str_clean.ends_with("/environ"))
    {
        return Err("Access to sensitive system file is denied");
    }

    // SSH private keys denied from reading
    if let Some(file_name) = canonical.file_name().and_then(|n| n.to_str()) {
        let is_private_key_name = file_name.starts_with("id_")
            && !file_name.ends_with(".pub")
            && !file_name.ends_with(".cert");
        let is_key_file = file_name.ends_with(".pem") || file_name.ends_with(".key");
        let in_ssh_dir = canonical.components().any(|c| c.as_os_str() == ".ssh");
        if in_ssh_dir && (is_private_key_name || is_key_file) {
            return Err("Access to sensitive system file is denied");
        }
    }

    // Protect WADM's own secret keys, database files, and auth configuration
    if let Some(file_name) = canonical.file_name().and_then(|n| n.to_str()) {
        if file_name == "wadm.db"
            || file_name.starts_with("wadm.db-")
            || file_name == "korgan.db"
            || file_name.starts_with("korgan.db-")
            || file_name.starts_with(".korgan")
            || file_name == "wadm-ssl.json"
            || file_name == "wadm-auth.json"
            || file_name.starts_with(".wadm")
            || file_name == "privkey.pem"
        {
            return Err("Access to WADM internal credentials is forbidden");
        }
    }
    if path_str_clean.ends_with(".wadm_jwt_secret")
        || path_str_clean.ends_with("wadm-auth.json")
        || path_str_clean.ends_with("wadm.db")
        || path_str_clean.ends_with("wadm.db-wal")
        || path_str_clean.ends_with("wadm.db-shm")
        || path_str_clean.ends_with("wadm-ssl.json")
    {
        return Err("Access to WADM internal credentials is forbidden");
    }

    // Host and cloud credentials that are never legitimately edited through a web
    // file manager. Reading them would hand the caller other systems' secrets.
    if is_credential_store(&canonical, &path_str_clean) {
        return Err("Access to sensitive system file is denied");
    }

    if allow_write {
        if path_str_clean == "/" {
            return Err("Modifying filesystem root is forbidden");
        }

        // Critical system trees where arbitrary write can lead to privilege escalation / takeover
        let forbidden_write_prefixes = [
            "/etc",
            "/boot",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/proc",
            "/sys",
            "/dev",
            "/root/.ssh",
        ];
        for prefix in forbidden_write_prefixes {
            if path_str_clean == prefix || path_str_clean.starts_with(&format!("{}/", prefix)) {
                return Err("Modifying critical system path is forbidden");
            }
        }

        // Global protection against authorized_keys backdoor injection across all users
        if let Some(file_name) = canonical.file_name().and_then(|n| n.to_str()) {
            if file_name == "authorized_keys" || file_name == "authorized_keys2" {
                return Err("Modifying critical system path is forbidden");
            }
            // Shell start-up files run with the privileges of whoever logs in next
            // (often root through the web terminal), so writing them is a privilege
            // escalation path for lower roles. Use the terminal to edit these.
            if SHELL_STARTUP_FILES.contains(&file_name) {
                return Err("Modifying critical system path is forbidden");
            }
        }
    }

    Ok(canonical)
}

/// Filesystem browsing exposes the whole host to the caller, so even read-only
/// endpoints require at least the Operator role (Viewers get 403).
fn require_file_access(
    user: &crate::auth::AuthenticatedUser,
    audit: &crate::audit::AuditLogger,
    action: &str,
    path: &str,
) -> Option<HttpResponse> {
    if user.require_operator().is_err() {
        audit.log_denied(
            user,
            action,
            Some(path),
            Some("Requires Operator or Admin role"),
        );
        return Some(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        })));
    }
    None
}

pub async fn list_files(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    query: web::Query<FileRequest>,
) -> impl Responder {
    if let Some(resp) = require_file_access(&user, &audit, "FILE_LIST", &query.path) {
        return resp;
    }
    let req_path = match validate_for_user(&user, &query.path, false) {
        Ok(p) => p,
        Err(err) => return HttpResponse::BadRequest().json(err),
    };

    if !req_path.exists() || !req_path.is_dir() {
        return HttpResponse::BadRequest().json("Path does not exist or is not a directory");
    }

    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(&req_path) {
        for entry in entries.flatten() {
            if let Ok(metadata) = entry.metadata() {
                let is_dir = metadata.is_dir();
                let size = if is_dir { 0 } else { metadata.len() };
                #[cfg(unix)]
                let mode = metadata.permissions().mode();
                #[cfg(not(unix))]
                let mode = if metadata.permissions().readonly() {
                    0o444
                } else {
                    0o644
                };
                let modified = metadata
                    .modified()
                    .map(|sys_time| {
                        let dt: DateTime<Local> = sys_time.into();
                        dt.format("%Y-%m-%d %H:%M:%S").to_string()
                    })
                    .unwrap_or_else(|_| "Unknown".to_string());

                files.push(FileInfo {
                    name: entry.file_name().to_string_lossy().to_string(),
                    path: entry.path().to_string_lossy().to_string(),
                    is_dir,
                    size,
                    permissions: get_permissions_string(mode),
                    modified_at: modified,
                });
            }
        }
    }

    files.sort_by(|a, b| {
        if a.is_dir && !b.is_dir {
            std::cmp::Ordering::Less
        } else if !a.is_dir && b.is_dir {
            std::cmp::Ordering::Greater
        } else {
            a.name.to_lowercase().cmp(&b.name.to_lowercase())
        }
    });

    HttpResponse::Ok().json(files)
}

pub async fn read_file(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    query: web::Query<FileRequest>,
) -> impl Responder {
    if let Some(resp) = require_file_access(&user, &audit, "FILE_READ", &query.path) {
        return resp;
    }
    let path = match validate_for_user(&user, &query.path, false) {
        Ok(p) => p,
        Err(err) => return HttpResponse::BadRequest().json(err),
    };

    if !path.exists() || path.is_dir() {
        return HttpResponse::BadRequest().json("File does not exist or is a directory");
    }

    let metadata = match fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => {
            return HttpResponse::InternalServerError()
                .json(format!("Failed to read metadata: {}", e))
        }
    };

    if !metadata.is_file() {
        return HttpResponse::BadRequest()
            .json("Only regular files can be read (devices, pipes, and sockets are forbidden)");
    }

    if metadata.len() > 10 * 1024 * 1024 {
        return HttpResponse::BadRequest().json("File is too large to read into memory (max 10MB)");
    }

    let file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            return HttpResponse::InternalServerError().json(format!("Failed to open file: {}", e))
        }
    };

    let mut buffer = String::new();
    let mut handle = file.take(10 * 1024 * 1024 + 1);
    match handle.read_to_string(&mut buffer) {
        Ok(bytes_read) => {
            if bytes_read > 10 * 1024 * 1024 {
                HttpResponse::BadRequest().json("File is too large to read into memory (max 10MB)")
            } else {
                HttpResponse::Ok().json(buffer)
            }
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::InvalidData {
                HttpResponse::BadRequest()
                    .json("File appears to be binary and cannot be edited as text.")
            } else {
                HttpResponse::InternalServerError().json(format!("Failed to read file: {}", e))
            }
        }
    }
}

pub async fn write_file(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    body: web::Json<FileWriteRequest>,
) -> impl Responder {
    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "FILE_WRITE",
            Some(&body.path),
            Some("Requires Operator or Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let path = match validate_for_user(&user, &body.path, true) {
        Ok(p) => p,
        Err(err) => return HttpResponse::BadRequest().json(err),
    };

    if path.exists() && path.is_dir() {
        return HttpResponse::BadRequest().json("Path is a directory");
    }

    match fs::write(&path, &body.content) {
        Ok(_) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "FILE_WRITE",
                Some(&body.path),
                &user.client_ip,
                "SUCCESS",
                None,
            );
            HttpResponse::Ok().json("File saved successfully")
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "FILE_WRITE",
                Some(&body.path),
                &user.client_ip,
                "FAILED",
                Some(&e.to_string()),
            );
            HttpResponse::InternalServerError().json(format!("Failed to save file: {}", e))
        }
    }
}

pub async fn create_item(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    body: web::Json<FileCreateRequest>,
) -> impl Responder {
    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "FILE_CREATE",
            Some(&body.path),
            Some("Requires Operator or Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let path = match validate_for_user(&user, &body.path, true) {
        Ok(p) => p,
        Err(err) => return HttpResponse::BadRequest().json(err),
    };

    if path.exists() {
        return HttpResponse::BadRequest().json("Path already exists");
    }

    if body.is_dir {
        match fs::create_dir_all(&path) {
            Ok(_) => {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "FILE_CREATE",
                    Some(&body.path),
                    &user.client_ip,
                    "SUCCESS",
                    Some("Directory created"),
                );
                HttpResponse::Ok().json("Directory created successfully")
            }
            Err(e) => {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "FILE_CREATE",
                    Some(&body.path),
                    &user.client_ip,
                    "FAILED",
                    Some(&e.to_string()),
                );
                HttpResponse::InternalServerError()
                    .json(format!("Failed to create directory: {}", e))
            }
        }
    } else {
        match fs::File::create(&path) {
            Ok(_) => {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "FILE_CREATE",
                    Some(&body.path),
                    &user.client_ip,
                    "SUCCESS",
                    Some("File created"),
                );
                HttpResponse::Ok().json("File created successfully")
            }
            Err(e) => {
                audit.log(
                    &user.username,
                    user.role.as_str(),
                    "FILE_CREATE",
                    Some(&body.path),
                    &user.client_ip,
                    "FAILED",
                    Some(&e.to_string()),
                );
                HttpResponse::InternalServerError().json(format!("Failed to create file: {}", e))
            }
        }
    }
}

/// Upper bound on entries inspected before a recursive delete is refused as too large
/// to verify.
const MAX_DELETE_SCAN_ENTRIES: usize = 200_000;

/// `validate_and_sanitize_path` only looks at the final path component, but
/// `remove_dir_all` also removes everything below it. This refuses deletions that would
/// take WADM's credentials (or anything else the read policy protects) down with them:
/// the data directory itself, any of its parents, and any directory whose tree contains
/// a protected file. Symlinks are never followed.
fn guard_recursive_delete(path: &Path, data_dir: &Path) -> Result<(), &'static str> {
    let path = normalize_components(path);
    let data_dir = normalize_components(&data_dir.canonicalize().unwrap_or(data_dir.to_path_buf()));
    if data_dir.starts_with(&path) {
        return Err("Deleting the WADM data directory or one of its parents is forbidden");
    }

    let is_real_dir = fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false);
    if !is_real_dir {
        return Ok(());
    }

    let mut stack = vec![path];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => return Err("Directory contents could not be inspected"),
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_DELETE_SCAN_ENTRIES {
                return Err("Directory is too large to verify before deleting");
            }
            let child = entry.path();
            if enforce_path_policy(child.clone(), false).is_err() {
                return Err("Directory contains protected files and cannot be deleted");
            }
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(child);
            }
        }
    }
    Ok(())
}

pub async fn delete_item(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    query: web::Query<FileRequest>,
) -> impl Responder {
    if user.require_admin().is_err() {
        audit.log_denied(
            &user,
            "FILE_DELETE",
            Some(&query.path),
            Some("Requires Admin role"),
        );
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        }));
    }

    let path = match validate_for_user(&user, &query.path, true) {
        Ok(p) => p,
        Err(err) => return HttpResponse::BadRequest().json(err),
    };

    if !path.exists() {
        return HttpResponse::NotFound().json("Path does not exist");
    }

    let path_str = path.to_string_lossy();
    if path_str == "/"
        || path_str == "/root"
        || path_str == "/home"
        || path_str == "/var"
        || path_str == "/tmp"
        || path_str == "/usr"
        || path_str == "/etc"
        || path_str == "/opt"
        || path_str == "/srv"
        || path_str == "/mnt"
        || path_str == "/media"
    {
        return HttpResponse::BadRequest().json("Deleting system root directories is forbidden");
    }

    if let Err(reason) = guard_recursive_delete(&path, &crate::api::auth::get_data_dir()) {
        audit.log_denied(&user, "FILE_DELETE", Some(&query.path), Some(reason));
        return HttpResponse::BadRequest().json(reason);
    }

    let result = if path.is_dir() {
        fs::remove_dir_all(&path)
    } else {
        fs::remove_file(&path)
    };

    match result {
        Ok(_) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "FILE_DELETE",
                Some(&query.path),
                &user.client_ip,
                "SUCCESS",
                None,
            );
            HttpResponse::Ok().json("Deleted successfully")
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "FILE_DELETE",
                Some(&query.path),
                &user.client_ip,
                "FAILED",
                Some(&e.to_string()),
            );
            HttpResponse::InternalServerError().json(format!("Failed to delete: {}", e))
        }
    }
}

pub async fn download_file(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    query: web::Query<FileRequest>,
) -> Result<NamedFile, Error> {
    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "FILE_DOWNLOAD",
            Some(&query.path),
            Some("Requires Operator or Admin role"),
        );
        return Err(actix_web::error::ErrorForbidden("Insufficient permissions"));
    }
    let path = match validate_for_user(&user, &query.path, false) {
        Ok(p) => p,
        Err(err) => return Err(actix_web::error::ErrorBadRequest(err)),
    };

    if !path.exists() || path.is_dir() {
        return Err(actix_web::error::ErrorBadRequest(
            "Path does not exist or is a directory",
        ));
    }

    let metadata = fs::metadata(&path).map_err(actix_web::error::ErrorInternalServerError)?;
    if !metadata.is_file() {
        return Err(actix_web::error::ErrorBadRequest(
            "Only regular files can be downloaded",
        ));
    }

    NamedFile::open(path).map_err(|e| e.into())
}

pub async fn upload_file(
    user: crate::auth::AuthenticatedUser,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    query: web::Query<FileRequest>,
    mut payload: Multipart,
) -> Result<HttpResponse, Error> {
    if user.require_operator().is_err() {
        audit.log_denied(
            &user,
            "FILE_UPLOAD",
            Some(&query.path),
            Some("Requires Operator or Admin role"),
        );
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        })));
    }

    let target_dir = match validate_for_user(&user, &query.path, true) {
        Ok(p) => p,
        Err(err) => return Ok(HttpResponse::BadRequest().json(err)),
    };

    if !target_dir.exists() || !target_dir.is_dir() {
        return Ok(HttpResponse::BadRequest().json("Target directory does not exist"));
    }

    while let Ok(Some(mut field)) = payload.try_next().await {
        let content_disposition = field.content_disposition();
        if let Some(filename) = content_disposition.get_filename() {
            // Strip any directory traversal components from the filename itself
            let safe_filename = match Path::new(filename).file_name() {
                Some(f) => f,
                None => continue,
            };

            let filepath = target_dir.join(safe_filename);
            let safe_filepath_str = filepath.to_string_lossy();
            if let Err(err) = validate_for_user(&user, &safe_filepath_str, true) {
                return Ok(HttpResponse::BadRequest().json(err));
            }

            let mut f = fs::File::create(&filepath)?;
            while let Ok(Some(chunk)) = field.try_next().await {
                f.write_all(&chunk)?;
            }
        }
    }

    audit.log(
        &user.username,
        user.role.as_str(),
        "FILE_UPLOAD",
        Some(&query.path),
        &user.client_ip,
        "SUCCESS",
        None,
    );

    Ok(HttpResponse::Ok().json("Upload complete"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_credential_key_is_denied_wherever_it_lives() {
        let dir = scratch_dir("dns_key");
        let p = dir.join(".wadm_dns_key");
        fs::write(&p, [7u8; 32]).unwrap();
        for allow_write in [false, true] {
            assert!(
                validate_and_sanitize_path(p.to_str().unwrap(), allow_write).is_err(),
                ".wadm_dns_key must not be accessible (write={allow_write})"
            );
        }
        // Control: an ordinary neighbour is readable, so the denial above is about the key.
        let control = dir.join("notes.txt");
        fs::write(&control, b"ok").unwrap();
        assert!(validate_and_sanitize_path(control.to_str().unwrap(), false).is_ok());
        let data = dir.join("elsewhere");
        fs::create_dir_all(&data).unwrap();
        let tree = dir.join("backup");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join(".wadm_dns_key"), b"k").unwrap();
        assert!(
            guard_recursive_delete(&tree, &data).is_err(),
            "a tree containing .wadm_dns_key must not be deletable"
        );
    }

    #[test]
    fn test_korgan_internal_secrets_are_denied() {
        for name in [
            ".korgan_ed25519.pem",
            ".korgan_aes_master_key",
            "korgan.db",
            "korgan.db-wal",
            "korgan.db-shm",
        ] {
            let dir = std::env::temp_dir().join("wadm_files_test_korgan");
            std::fs::create_dir_all(&dir).unwrap();
            let p = dir.join(name);
            std::fs::write(&p, b"secret").unwrap();
            assert!(
                validate_and_sanitize_path(p.to_str().unwrap(), false).is_err(),
                "{name} must not be readable through the file API"
            );
            let _ = std::fs::remove_file(&p);
        }
    }

    #[test]
    fn test_redundant_separators_cannot_bypass_write_denylist() {
        // musl's realpath(3) keeps a leading "//", so the policy must normalize first.
        for p in [
            "//etc/cron.d/x",
            "//etc/sudoers.d/x",
            "//etc/ld.so.preload",
            "///etc/profile.d/x.sh",
            "/etc//cron.d//x",
            "/etc/./cron.d/x",
            "//usr/local/bin/x",
            "//bin/x",
            "//root/.ssh/foo",
        ] {
            assert!(
                enforce_path_policy(PathBuf::from(p), true).is_err(),
                "{p} must be forbidden for writing"
            );
        }
        for p in [
            "//etc/shadow",
            "///etc/gshadow",
            "//var/lib/wadm/.wadm_jwt_secret",
        ] {
            assert!(
                enforce_path_policy(PathBuf::from(p), false).is_err(),
                "{p} must be forbidden for reading"
            );
        }
    }

    #[test]
    fn test_host_keys_and_credential_stores_are_denied() {
        for p in [
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/ssh/ssh_host_rsa_key",
            "/etc/letsencrypt/live/example.com/privkey.pem",
            "/etc/letsencrypt/archive/example.com/privkey3.pem",
            "/etc/letsencrypt/accounts/acme-v02.api.letsencrypt.org/directory/abc/private_key.json",
            "/etc/wireguard/wg0.conf",
            "/etc/pki/tls/private/server.key",
            "/root/.aws/credentials",
            "/home/alice/.aws/credentials",
            "/home/alice/.docker/config.json",
            "/home/alice/.kube/config",
            "/home/alice/.netrc",
            "/home/alice/.git-credentials",
            "/home/alice/.pgpass",
            "/home/alice/.npmrc",
            "/home/alice/.pypirc",
            "/home/alice/.config/gcloud/application_default_credentials.json",
            "/home/alice/.gnupg/private-keys-v1.d/abc.key",
            "/home/alice/.bash_history",
            "/home/alice/.zsh_history",
            "/home/alice/.mysql_history",
            "/home/alice/.psql_history",
        ] {
            for allow_write in [false, true] {
                assert!(
                    enforce_path_policy(PathBuf::from(p), allow_write).is_err(),
                    "{p} (write={allow_write}) must be denied"
                );
            }
        }
    }

    #[test]
    fn test_public_counterparts_and_ordinary_files_stay_accessible() {
        for p in [
            "/etc/ssh/ssh_host_ed25519_key.pub",
            "/etc/ssh/sshd_config",
            "/etc/letsencrypt/live/example.com/fullchain.pem",
            "/home/alice/.aws/config",
            "/home/alice/.docker/daemon.json",
            "/home/alice/.config/htop/htoprc",
            "/home/alice/project/.env",
            "/var/log/syslog",
        ] {
            assert!(
                enforce_path_policy(PathBuf::from(p), false).is_ok(),
                "{p} must stay readable"
            );
        }
    }

    #[test]
    fn test_file_roots_parsing() {
        let a = scratch_dir("roots_parse_a");
        let b = scratch_dir("roots_parse_b");

        assert_eq!(parse_file_roots(None), FileRoots::Unrestricted);
        assert_eq!(parse_file_roots(Some("")), FileRoots::Unrestricted);
        assert_eq!(parse_file_roots(Some("   ")), FileRoots::Unrestricted);

        let both = format!("{}:{}", a.display(), b.display());
        assert_eq!(
            parse_file_roots(Some(&both)),
            FileRoots::Restricted(vec![a.canonicalize().unwrap(), b.canonicalize().unwrap()])
        );

        // Relative, missing and empty entries are dropped; the valid one survives.
        let mixed = format!("relative/dir::/definitely/not/here:{}", a.display());
        assert_eq!(
            parse_file_roots(Some(&mixed)),
            FileRoots::Restricted(vec![a.canonicalize().unwrap()])
        );

        // A configured but entirely invalid value must fail closed, not open.
        assert_eq!(
            parse_file_roots(Some("relative/dir:/definitely/not/here")),
            FileRoots::Restricted(Vec::new())
        );
    }

    #[test]
    fn test_operator_is_confined_to_roots_and_admin_is_not() {
        let root = scratch_dir("confine_root").canonicalize().unwrap();
        let outside = scratch_dir("confine_outside").canonicalize().unwrap();
        let roots = parse_file_roots(root.to_str());

        assert!(enforce_file_roots(&root, false, &roots).is_ok());
        assert!(enforce_file_roots(&root.join("a/b.txt"), false, &roots).is_ok());
        assert!(enforce_file_roots(&outside.join("x"), false, &roots).is_err());
        // A sibling that only shares a string prefix with the root is outside it.
        let sibling = PathBuf::from(format!("{}-evil/x", root.display()));
        assert!(enforce_file_roots(&sibling, false, &roots).is_err());

        // Admins are exempt (they can reach the host through the terminal anyway).
        assert!(enforce_file_roots(&outside.join("x"), true, &roots).is_ok());
        // No roots configured: nobody is confined.
        assert!(enforce_file_roots(&outside, false, &FileRoots::Unrestricted).is_ok());
        // Roots configured but none usable: operators are locked out, admins are not.
        assert!(enforce_file_roots(&root, false, &FileRoots::Restricted(Vec::new())).is_err());
        assert!(enforce_file_roots(&root, true, &FileRoots::Restricted(Vec::new())).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_inside_a_root_cannot_escape_it() {
        let root = scratch_dir("symlink_root").canonicalize().unwrap();
        let outside = scratch_dir("symlink_outside").canonicalize().unwrap();
        fs::write(outside.join("secret.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let roots = parse_file_roots(root.to_str());

        let through_link = root.join("link/secret.txt");
        let operator = validate_with_roots(through_link.to_str().unwrap(), false, false, &roots);
        assert!(operator.is_err(), "symlink must not escape the root");
        let admin = validate_with_roots(through_link.to_str().unwrap(), false, true, &roots);
        assert!(admin.is_ok());

        let inside = root.join("note.txt");
        fs::write(&inside, b"x").unwrap();
        assert!(validate_with_roots(inside.to_str().unwrap(), false, false, &roots).is_ok());
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wadm_files_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_recursive_delete_refuses_data_dir_and_its_parents() {
        let root = scratch_dir("del_data");
        let data = root.join("lib").join("wadm");
        fs::create_dir_all(&data).unwrap();

        assert!(
            guard_recursive_delete(&data, &data).is_err(),
            "data dir itself"
        );
        assert!(
            guard_recursive_delete(&root.join("lib"), &data).is_err(),
            "parent"
        );
        assert!(guard_recursive_delete(&root, &data).is_err(), "grandparent");
        // A sibling that does not contain the data dir stays deletable.
        let other = root.join("other");
        fs::create_dir_all(&other).unwrap();
        assert!(guard_recursive_delete(&other, &data).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_recursive_delete_refuses_trees_holding_protected_files() {
        let root = scratch_dir("del_tree");
        let data = root.join("elsewhere");
        fs::create_dir_all(&data).unwrap();
        let tree = root.join("backup");
        fs::create_dir_all(tree.join("nested/deeper")).unwrap();
        fs::write(tree.join("notes.txt"), b"ok").unwrap();
        assert!(guard_recursive_delete(&tree, &data).is_ok());

        for name in [
            "wadm-auth.json",
            ".wadm_jwt_secret",
            ".korgan_ed25519.pem",
            "wadm.db",
        ] {
            let secret = tree.join("nested/deeper").join(name);
            fs::write(&secret, b"secret").unwrap();
            assert!(
                guard_recursive_delete(&tree, &data).is_err(),
                "a tree containing {name} must not be deletable"
            );
            fs::remove_file(&secret).unwrap();
        }
        assert!(guard_recursive_delete(&tree, &data).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_recursive_delete_guard_ignores_symlinked_dirs() {
        let root = scratch_dir("del_symlink");
        let data = root.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("wadm-auth.json"), b"secret").unwrap();
        let tree = root.join("tree");
        fs::create_dir_all(&tree).unwrap();
        std::os::unix::fs::symlink(&data, tree.join("link")).unwrap();
        // The symlink is removed, not followed, so the protected file is safe.
        assert!(guard_recursive_delete(&tree, &data).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_policy_returns_normalized_path() {
        // Compare as text: `PathBuf` equality is component-wise and would hide a
        // leftover "//".
        let out = enforce_path_policy(PathBuf::from("//tmp//a/./b"), true).unwrap();
        assert_eq!(out.to_str().unwrap(), "/tmp/a/b");
    }

    #[test]
    fn test_shell_startup_files_are_not_writable() {
        for p in [
            "/root/.bashrc",
            "/home/alice/.profile",
            "/home/alice/.zshrc",
            "//root/.bash_profile",
        ] {
            assert!(
                enforce_path_policy(PathBuf::from(p), true).is_err(),
                "{p} must be forbidden for writing"
            );
        }
        // Reading them stays allowed, and ordinary files remain writable.
        assert!(enforce_path_policy(PathBuf::from("/root/.bashrc"), false).is_ok());
        assert!(enforce_path_policy(PathBuf::from("/tmp/notes.txt"), true).is_ok());
    }

    #[test]
    fn test_path_sanitization_blocked() {
        assert!(validate_and_sanitize_path("", false).is_err());
        assert!(validate_and_sanitize_path("foo/../bar", false).is_err());
        assert!(validate_and_sanitize_path("/etc/shadow", false).is_err());
        assert!(validate_and_sanitize_path("/etc/shadow-", false).is_err());
        assert!(validate_and_sanitize_path("/etc/sudoers", false).is_err());
        assert!(validate_and_sanitize_path("/etc/sudoers.d/custom", true).is_err());
        assert!(validate_and_sanitize_path("/proc/sys/kernel", true).is_err());
        assert!(validate_and_sanitize_path("/etc/passwd", true).is_err());
        assert!(validate_and_sanitize_path("/etc/cron.d/backdoor", true).is_err());
        assert!(validate_and_sanitize_path("/root/.ssh/authorized_keys", true).is_err());
        assert!(validate_and_sanitize_path("/home/user/.ssh/authorized_keys", true).is_err());
        assert!(validate_and_sanitize_path("/root/.ssh/id_rsa", false).is_err());
        assert!(validate_and_sanitize_path("/home/user/.ssh/id_ed25519", false).is_err());
        assert!(validate_and_sanitize_path("/proc/1/environ", false).is_err());
        assert!(validate_and_sanitize_path("/", true).is_err());
        assert!(validate_and_sanitize_path(".wadm_jwt_secret", true).is_err());
        assert!(validate_and_sanitize_path("wadm-auth.json", true).is_err());
        assert!(validate_and_sanitize_path("wadm.db", false).is_err());
        assert!(validate_and_sanitize_path("data/wadm.db", false).is_err());
        assert!(validate_and_sanitize_path("wadm.db-wal", false).is_err());
        assert!(validate_and_sanitize_path("wadm.db-shm", false).is_err());
        assert!(validate_and_sanitize_path("wadm-ssl.json", false).is_err());
        assert!(validate_and_sanitize_path("privkey.pem", false).is_err());
    }

    #[test]
    fn test_path_sanitization_hardened_invariants() {
        // 1. Write protection strictly forbids writing to /etc/passwd:
        let write_passwd = validate_and_sanitize_path("/etc/passwd", true);
        assert!(
            write_passwd.is_err(),
            "/etc/passwd must be forbidden for writing!"
        );

        // 2. Sensitive shadow backups and keys are blocked from reading:
        assert!(validate_and_sanitize_path("/etc/shadow-", false).is_err());
        assert!(validate_and_sanitize_path("/etc/shadow.bak", false).is_err());
        assert!(validate_and_sanitize_path("/root/.ssh/id_rsa", false).is_err());
        assert!(validate_and_sanitize_path("/root/.ssh/id_ed25519", false).is_err());

        // 3. Regular world-readable system files can be read if present:
        if Path::new("/etc/passwd").exists() {
            let read_passwd = validate_and_sanitize_path("/etc/passwd", false);
            assert!(
                read_passwd.is_ok(),
                "/etc/passwd read should be allowed for system inspection"
            );
        }
    }

    #[test]
    fn test_device_file_is_not_regular_file() {
        if Path::new("/dev/zero").exists() {
            let meta = fs::metadata("/dev/zero").unwrap();
            assert!(
                !meta.is_file(),
                "/dev/zero must not be considered a regular file"
            );
        }
    }
}
