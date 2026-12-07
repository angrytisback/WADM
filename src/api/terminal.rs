use crate::api::auth::{Claims, JWT_SECRET};
use actix_web::{web, Error, HttpMessage, HttpRequest, HttpResponse};
use actix_ws::AggregatedMessage;
use futures_util::StreamExt;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use portable_pty::{CommandBuilder, NativePtySystem, PtySize, PtySystem};
use std::io::{Read, Write};
use std::sync::Mutex;
use std::thread;
use tokio::sync::mpsc;

use crate::api::config::AppConfig;

#[allow(dead_code)]
#[derive(serde::Deserialize)]
pub struct WsQuery {
    token: Option<String>,
}

/// Collapse repeated identical denials (a client retrying a refused handshake) into one
/// audit record per user and reason per window, so retries cannot flood the audit log.
const DENIAL_AUDIT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// Parse a `RESIZE:<cols>x<rows>` control frame, rejecting malformed or out-of-range values.
pub(crate) fn parse_resize_command(text: &str) -> Option<(u16, u16)> {
    let dims = text.strip_prefix("RESIZE:")?;
    let (cols, rows) = dims.split_once('x')?;
    let cols: u16 = cols.parse().ok()?;
    let rows: u16 = rows.parse().ok()?;
    if !(1..=500).contains(&cols) {
        return None;
    }
    if !(1..=200).contains(&rows) {
        return None;
    }
    Some((cols, rows))
}

fn should_audit_denial(user: &str, reason: &str) -> bool {
    static SEEN: std::sync::Mutex<Option<std::collections::HashMap<String, std::time::Instant>>> =
        std::sync::Mutex::new(None);
    let mut guard = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(Default::default);
    let now = std::time::Instant::now();
    map.retain(|_, t| now.duration_since(*t) < DENIAL_AUDIT_WINDOW);
    let key = format!("{user}\u{0}{reason}");
    if map.contains_key(&key) {
        return false;
    }
    map.insert(key, now);
    true
}

pub async fn ws_terminal(
    req: HttpRequest,
    stream: web::Payload,
    config_data: web::Data<Mutex<AppConfig>>,
    audit: web::Data<std::sync::Arc<crate::audit::AuditLogger>>,
    _query: web::Query<WsQuery>,
) -> Result<HttpResponse, Error> {
    let client_ip = crate::auth::extract_client_ip(&req);

    let claims = if let Some(ext_claims) = req.extensions().get::<Claims>().cloned() {
        ext_claims
    } else {
        let token = match crate::auth::extract_token(&req) {
            Some(t) if !t.is_empty() => t,
            _ => return Ok(HttpResponse::Unauthorized().body("Missing token")),
        };

        let validation = Validation::new(Algorithm::HS256);
        let token_data = match decode::<Claims>(
            &token,
            &DecodingKey::from_secret(JWT_SECRET.as_slice()),
            &validation,
        ) {
            Ok(c) => c,
            Err(_) => return Ok(HttpResponse::Unauthorized().body("Invalid token")),
        };

        let claims = token_data.claims;

        if let Some(user_db) =
            req.app_data::<web::Data<std::sync::Arc<crate::auth::UserDatabase>>>()
        {
            let token_hash = crate::auth::hash_token(&token);
            if user_db.is_token_revoked(&token_hash, &claims.sub, claims.iat) {
                return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
                    "error": "Token has been revoked"
                })));
            }
        }

        claims
    };
    if claims.role != crate::auth::UserRole::Admin {
        log::warn!(
            "Unauthorized terminal access attempt by user '{}' with role '{}'",
            claims.sub,
            claims.role
        );
        if should_audit_denial(&claims.sub, "role") {
            audit.log(
                &claims.sub,
                claims.role.as_str(),
                "TERMINAL_CONNECT",
                None,
                &client_ip,
                "DENIED",
                Some("Terminal access requires Admin role"),
            );
        }
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Insufficient permissions"
        })));
    }

    {
        let config = config_data.lock().unwrap_or_else(|e| e.into_inner());
        if !config.developer_mode {
            log::warn!("Attempted terminal access without Developer Mode enabled.");
            if should_audit_denial(&claims.sub, "devmode") {
                audit.log(
                    &claims.sub,
                    claims.role.as_str(),
                    "TERMINAL_CONNECT",
                    None,
                    &client_ip,
                    "DENIED",
                    Some("Developer Mode is disabled"),
                );
            }
            return Ok(HttpResponse::Forbidden().body("Developer Mode is disabled"));
        }
    }

    audit.log(
        &claims.sub,
        claims.role.as_str(),
        "TERMINAL_CONNECT",
        None,
        &client_ip,
        "SUCCESS",
        Some("Interactive PTY session started"),
    );

    let (mut res, mut session, stream) = actix_ws::handle(&req, stream)?;

    // The browser passes the JWT as the WebSocket subprotocol (it cannot set headers). A browser
    // fails the handshake unless the server answers with one of the offered subprotocols.
    if let Some(offered) = req
        .headers()
        .get(actix_web::http::header::SEC_WEBSOCKET_PROTOCOL)
    {
        if let Some(first) = offered
            .to_str()
            .ok()
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .and_then(|v| actix_web::http::header::HeaderValue::from_str(v).ok())
        {
            res.headers_mut()
                .insert(actix_web::http::header::SEC_WEBSOCKET_PROTOCOL, first);
        }
    }

    let mut stream = stream
        .aggregate_continuations()
        .max_continuation_size(2 * 1024 * 1024);

    actix_web::rt::spawn(async move {
        let pty_system = NativePtySystem::default();

        let pair = match pty_system.openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        }) {
            Ok(p) => p,
            Err(e) => {
                log::error!("Failed to create PTY: {}", e);
                let _ = session
                    .text("\r\n\x1b[31mError: Failed to allocate pseudo-terminal\x1b[0m\r\n")
                    .await;
                let _ = session.close(None).await;
                return;
            }
        };

        let shell = if std::path::Path::new("/bin/bash").exists()
            || std::path::Path::new("/usr/bin/bash").exists()
        {
            "bash"
        } else {
            "sh"
        };
        let mut cmd = CommandBuilder::new(shell);
        cmd.env_remove("WADM_SETUP_TOKEN");
        cmd.env_remove("DATABASE_URL");
        cmd.env_remove("REDIS_URL");
        cmd.env_remove("KORGAN__DATABASE__URL");
        cmd.env_remove("KORGAN__REDIS__URL");
        for (k, _) in std::env::vars() {
            if k.starts_with("KORGAN__SECURITY__")
                || k.starts_with("KORGAN__MAIL__")
                || k.starts_with("KORGAN__OAUTH__")
            {
                cmd.env_remove(&k);
            }
        }
        let mut child = match pair.slave.spawn_command(cmd) {
            Ok(c) => c,
            Err(e) => {
                log::error!("Failed to spawn shell: {}", e);
                let _ = session
                    .text("\r\n\x1b[31mError: Failed to spawn shell process\x1b[0m\r\n")
                    .await;
                let _ = session.close(None).await;
                return;
            }
        };

        let mut reader = match pair.master.try_clone_reader() {
            Ok(r) => r,
            Err(e) => {
                log::error!("Failed to clone PTY reader: {}", e);
                let _ = session
                    .text("\r\n\x1b[31mError: Failed to initialize terminal reader\x1b[0m\r\n")
                    .await;
                let _ = session.close(None).await;
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        };

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);

        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });

        let mut writer = match pair.master.take_writer() {
            Ok(w) => w,
            Err(e) => {
                log::error!("Failed to take PTY writer: {}", e);
                let _ = session
                    .text("\r\n\x1b[31mError: Failed to initialize terminal writer\x1b[0m\r\n")
                    .await;
                let _ = session.close(None).await;
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        };

        loop {
            tokio::select! {
                Some(chunk) = rx.recv() => {

                    if session.binary(chunk).await.is_err() {
                        break;
                    }
                }

                Some(msg) = stream.next() => {
                    match msg {
                        Ok(AggregatedMessage::Binary(bin)) => {
                             if writer.write_all(&bin).is_err() {
                                 break;
                             }
                        }
                        Ok(AggregatedMessage::Text(text)) => {
                            if text.starts_with("RESIZE:") {
                                if let Some((cols, rows)) = parse_resize_command(&text) {
                                    let _ = pair.master.resize(PtySize {
                                        rows,
                                        cols,
                                        pixel_width: 0,
                                        pixel_height: 0,
                                    });
                                }
                            } else if writer.write_all(text.as_bytes()).is_err() {
                                break;
                            }
                        }
                        Ok(AggregatedMessage::Ping(msg)) => {
                            let _ = session.pong(&msg).await;
                        }
                        Ok(AggregatedMessage::Close(_)) => break,
                        _ => {}
                    }
                }
                else => break,
            }
        }

        // Clean up child process to prevent zombie/orphan processes
        let _ = child.kill();
        let _ = child.wait();
    });

    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::parse_resize_command;

    #[test]
    fn parses_valid_sizes() {
        assert_eq!(parse_resize_command("RESIZE:80x24"), Some((80, 24)));
        assert_eq!(parse_resize_command("RESIZE:1x1"), Some((1, 1)));
        assert_eq!(parse_resize_command("RESIZE:500x200"), Some((500, 200)));
    }

    #[test]
    fn rejects_zero_dimensions() {
        assert_eq!(parse_resize_command("RESIZE:0x24"), None);
        assert_eq!(parse_resize_command("RESIZE:80x0"), None);
        assert_eq!(parse_resize_command("RESIZE:0x0"), None);
    }

    #[test]
    fn rejects_out_of_range_dimensions() {
        assert_eq!(parse_resize_command("RESIZE:501x24"), None);
        assert_eq!(parse_resize_command("RESIZE:80x201"), None);
        assert_eq!(parse_resize_command("RESIZE:999x999"), None);
    }

    #[test]
    fn rejects_malformed_strings() {
        assert_eq!(parse_resize_command(""), None);
        assert_eq!(parse_resize_command("RESIZE:"), None);
        assert_eq!(parse_resize_command("RESIZE:80"), None);
        assert_eq!(parse_resize_command("RESIZE:80x"), None);
        assert_eq!(parse_resize_command("RESIZE:x24"), None);
        assert_eq!(parse_resize_command("RESIZE:axb"), None);
        assert_eq!(parse_resize_command("RESIZE:80x24x10"), None);
        assert_eq!(parse_resize_command("resize:80x24"), None);
        assert_eq!(parse_resize_command("80x24"), None);
    }
}

#[cfg(test)]
mod denial_audit_tests {
    use super::should_audit_denial;

    #[test]
    fn repeated_denials_are_audited_once_per_user_and_reason() {
        let user = format!("u-{}", uuid::Uuid::new_v4());
        assert!(should_audit_denial(&user, "devmode"));
        assert!(!should_audit_denial(&user, "devmode"));
        assert!(should_audit_denial(&user, "role"));
    }
}
