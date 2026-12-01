//! Verify and atomically consume ephemeral WebSocket/WebRTC ticket use case.

use std::sync::Arc;

use chrono::Utc;

use crate::application::error::AppError;
use crate::domain::entities::AccountStatus;
use crate::domain::value_objects::{SessionId, UserId};
use crate::ports::cache::{TokenStore, WsTicketPayload};
use crate::ports::repositories::{SessionRepository, UserRepository};

/// Upper bound for a client-presented WebSocket ticket (genuine ones are 43 characters).
const MAX_WS_TICKET_LEN: usize = 128;

/// Use case to verify and atomically consume a WebSocket ticket.
#[derive(Clone)]
pub struct VerifyWsTicketUseCase {
    token_store: Arc<dyn TokenStore>,
    user_repo: Option<Arc<dyn UserRepository>>,
    session_repo: Option<Arc<dyn SessionRepository>>,
}

impl std::fmt::Debug for VerifyWsTicketUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyWsTicketUseCase").finish()
    }
}

impl VerifyWsTicketUseCase {
    /// Creates a new [`VerifyWsTicketUseCase`].
    #[must_use]
    pub fn new(token_store: Arc<dyn TokenStore>) -> Self {
        Self {
            token_store,
            user_repo: None,
            session_repo: None,
        }
    }

    /// Attaches [`UserRepository`] and [`SessionRepository`] so ticket consumption
    /// additionally validates live session validity, active account status, and fresh role.
    #[must_use]
    pub fn with_repositories(
        mut self,
        user_repo: Arc<dyn UserRepository>,
        session_repo: Arc<dyn SessionRepository>,
    ) -> Self {
        self.user_repo = Some(user_repo);
        self.session_repo = Some(session_repo);
        self
    }

    /// Atomically consumes a ticket via `GETDEL` and verifies its session and user are active.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::TokenInvalid`] if the ticket is non-existent, expired, already consumed,
    /// or if its session or user account is revoked/inactive.
    pub async fn execute(&self, ticket: &str) -> Result<WsTicketPayload, AppError> {
        let trimmed = ticket.trim();
        // Genuine tickets are 43 base64url characters. The raw value becomes part of a cache
        // key, so reject anything empty, oversized or outside the base64url alphabet before
        // it can reach the store (no key-namespace tricks, no multi-megabyte keys).
        if trimmed.is_empty()
            || trimmed.len() > MAX_WS_TICKET_LEN
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(AppError::TokenInvalid);
        }

        // Atomically consume ticket (GETDEL)
        let Some(mut payload) = self.token_store.consume_ws_ticket(trimmed).await? else {
            return Err(AppError::TokenInvalid);
        };

        // Check if session has been revoked/blacklisted in Redis: blacklist:session:{sid}
        let blacklist_key = format!("blacklist:session:{}", payload.sid);
        if self.token_store.get_token(&blacklist_key).await?.is_some() {
            return Err(AppError::TokenInvalid);
        }

        // Defense-in-depth against live persistence when wired in HTTP/AppState:
        // verify session is unrevoked/unexpired and user is still `Active`, refreshing `role`.
        if let Some(ref session_repo) = self.session_repo {
            let sid: SessionId = payload.sid.parse().map_err(|_| AppError::TokenInvalid)?;
            let session = session_repo
                .find_by_id(&sid)
                .await?
                .ok_or(AppError::TokenInvalid)?;
            if !session.is_valid(Utc::now()) {
                return Err(AppError::TokenInvalid);
            }
            // The session must belong to the ticket's subject; a mismatched pair
            // (corrupted or forged payload) must never refresh another user's role.
            if session.user_id.to_string() != payload.sub {
                return Err(AppError::TokenInvalid);
            }
        }

        if let Some(ref user_repo) = self.user_repo {
            let uid: UserId = payload.sub.parse().map_err(|_| AppError::TokenInvalid)?;
            let user = user_repo
                .find_by_id(&uid)
                .await?
                .ok_or(AppError::TokenInvalid)?;
            if user.status != AccountStatus::Active {
                return Err(AppError::TokenInvalid);
            }
            payload.role = user.role.as_str().to_owned();
        }

        Ok(payload)
    }
}
