use crate::api::auth::Claims;
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::{body::EitherBody, Error, HttpMessage, HttpResponse};
use futures_util::future::{ok, LocalBoxFuture, Ready};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use std::rc::Rc;
use std::task::{Context, Poll};

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_normalized_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
    {
        return false;
    }

    for seg in path.split('/').skip(1) {
        let bytes = seg.as_bytes();
        let mut i = 0;
        let mut decoded_len = 0usize;
        let mut only_dots = true;

        while i < bytes.len() {
            let b = if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return false;
                }
                let Some(hi) = hex_val(bytes[i + 1]) else {
                    return false;
                };
                let Some(lo) = hex_val(bytes[i + 2]) else {
                    return false;
                };
                i += 3;
                (hi << 4) | lo
            } else {
                let b = bytes[i];
                i += 1;
                b
            };

            if b < 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'%' {
                return false;
            }
            if b != b'.' {
                only_dots = false;
            }
            decoded_len += 1;
        }

        if only_dots && (decoded_len == 1 || decoded_len == 2) {
            return false;
        }
    }

    true
}

pub(crate) fn should_bypass_auth(path: &str) -> bool {
    if !is_safe_normalized_path(path) {
        return false;
    }
    if path == "/api/auth/status"
        || path == "/api/auth/login"
        || path == "/api/auth/setup/init"
        || path == "/api/auth/setup/confirm"
        || path == "/api/auth/logout"
        || path == "/api/health"
        || path == "/api/cluster/tunnel"
    {
        return true;
    }
    if path == "/api/v1" || path.starts_with("/api/v1/") {
        return true;
    }
    if path == "/health"
        || path == "/health/live"
        || path == "/health/ready"
        || path == "/metrics"
        || path == "/.well-known/jwks.json"
        || path == "/openapi.json"
        || path == "/api-docs/openapi.json"
    {
        return true;
    }
    if path == "/docs" || path.starts_with("/docs/") {
        return true;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BridgeAuthError {
    Invalid,
    Revoked,
    Unavailable,
}

pub(crate) async fn verify_korgan_eddsa_token(
    token: &str,
    state: &::korgan::adapters::inbound::http::AppState,
) -> Result<Claims, BridgeAuthError> {
    let k_claims = state
        .token_signer()
        .verify_access_token(token)
        .map_err(|_| BridgeAuthError::Invalid)?;
    let now = chrono::Utc::now();
    if k_claims.is_expired(now)
        || k_claims.iss.as_ref() != state.settings().auth.issuer
        || k_claims.aud.as_ref() != state.settings().auth.audience
    {
        return Err(BridgeAuthError::Invalid);
    }
    match state
        .token_store
        .get_token(&format!("blacklist:session:{}", k_claims.sid))
        .await
    {
        Ok(Some(_)) => return Err(BridgeAuthError::Revoked),
        Err(_) => return Err(BridgeAuthError::Unavailable),
        Ok(None) => {}
    }
    match state.session_repo.find_by_id(&k_claims.sid).await {
        Ok(Some(sess)) if sess.is_valid(now) && sess.user_id == k_claims.sub => {}
        Ok(_) => return Err(BridgeAuthError::Revoked),
        Err(_) => return Err(BridgeAuthError::Unavailable),
    }
    let user = match state.user_repo().find_by_id(&k_claims.sub).await {
        Ok(Some(user)) if user.status == ::korgan::domain::entities::AccountStatus::Active => user,
        Ok(_) => return Err(BridgeAuthError::Invalid),
        Err(_) => return Err(BridgeAuthError::Unavailable),
    };
    let role = match user.role {
        ::korgan::domain::entities::UserRole::User => crate::auth::UserRole::Viewer,
        ::korgan::domain::entities::UserRole::Admin
        | ::korgan::domain::entities::UserRole::Superadmin => crate::auth::UserRole::Admin,
    };
    let sub = user
        .username
        .as_ref()
        .map_or_else(|| user.email.as_str().to_owned(), |u| u.as_str().to_owned());
    Ok(Claims {
        sub,
        role,
        exp: usize::try_from(k_claims.exp).unwrap_or(0),
        iat: usize::try_from(k_claims.iat).unwrap_or(0),
        jti: Some(k_claims.jti),
    })
}

pub struct Auth;

impl<S, B> Transform<S, ServiceRequest> for Auth
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = AuthMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(AuthMiddleware {
            service: Rc::new(service),
        })
    }
}

pub struct AuthMiddleware<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for AuthMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&self, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let path = req.path();

        if should_bypass_auth(path) {
            let fut = self.service.call(req);
            return Box::pin(async move {
                let res = fut.await?;
                Ok(res.map_into_left_body())
            });
        }

        // 1. Check HttpOnly cookie first
        let wadm_cookie = req.cookie("wadm_token").and_then(|cookie| {
            let val = cookie.value().trim().to_string();
            if val.is_empty() {
                None
            } else {
                Some(val)
            }
        });

        // 2. Check Authorization Bearer header
        let bearer = req.headers().get("Authorization").and_then(|value| {
            let parts: Vec<&str> = value.to_str().unwrap_or("").split_whitespace().collect();
            if parts.len() == 2 && parts[0].eq_ignore_ascii_case("bearer") {
                Some(parts[1].to_string())
            } else {
                None
            }
        });

        // 3. Fallback for WebSocket & SSE
        let ws_or_query = if path == "/api/terminal/ws"
            || path == "/api/stats/stream"
            || (path.starts_with("/api/jobs/") && path.ends_with("/stream"))
        {
            let from_proto = req
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|proto| {
                    let p = proto.to_str().unwrap_or("").trim().to_string();
                    if p.is_empty() {
                        None
                    } else {
                        Some(p)
                    }
                });
            from_proto.or_else(|| {
                let query = req.query_string();
                for pair in query.split('&') {
                    let mut kv = pair.split('=');
                    if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
                        if k == "token" && !v.is_empty() {
                            return Some(v.to_string());
                        }
                    }
                }
                None
            })
        } else {
            None
        };

        // 4. Check Korgan EdDSA cookie
        let korgan_cookie = req.cookie("__Host-access_token").and_then(|cookie| {
            let val = cookie.value().trim().to_string();
            if val.is_empty() {
                None
            } else {
                Some(val)
            }
        });

        let user_db = req
            .app_data::<actix_web::web::Data<std::sync::Arc<crate::auth::UserDatabase>>>()
            .cloned();
        let korgan_state = req
            .app_data::<actix_web::web::Data<::korgan::adapters::inbound::http::AppState>>()
            .cloned();
        let service = Rc::clone(&self.service);

        Box::pin(async move {
            let primary = wadm_cookie
                .as_ref()
                .or(bearer.as_ref())
                .or(ws_or_query.as_ref())
                .cloned();

            let forward = |req: ServiceRequest| {
                let fut = service.call(req);
                async move {
                    let res = fut.await?;
                    Ok(res.map_into_left_body())
                }
            };

            if let Some(token) = primary {
                let secret = crate::api::auth::JWT_SECRET.as_slice();
                match decode::<Claims>(
                    &token,
                    &DecodingKey::from_secret(secret),
                    &Validation::new(Algorithm::HS256),
                ) {
                    Ok(token_data) => {
                        if let Some(user_db) = user_db.as_ref() {
                            let token_hash = crate::auth::hash_token(&token);
                            if user_db.is_token_revoked(
                                &token_hash,
                                &token_data.claims.sub,
                                token_data.claims.iat,
                            ) {
                                let res = HttpResponse::Unauthorized().json(serde_json::json!({
                                    "error": "Token has been revoked"
                                }));
                                return Ok(ServiceResponse::new(req.into_parts().0, res)
                                    .map_into_right_body());
                            }
                        }
                        req.extensions_mut().insert(token_data.claims);
                        return forward(req).await;
                    }
                    Err(_) => {
                        if wadm_cookie.is_none() {
                            if let Some(kstate) = korgan_state.as_ref() {
                                match verify_korgan_eddsa_token(&token, kstate.get_ref()).await {
                                    Ok(claims) => {
                                        req.extensions_mut().insert(claims);
                                        return forward(req).await;
                                    }
                                    Err(BridgeAuthError::Revoked) => {
                                        let res =
                                            HttpResponse::Unauthorized().json(serde_json::json!({
                                                "error": "Token has been revoked"
                                            }));
                                        return Ok(ServiceResponse::new(req.into_parts().0, res)
                                            .map_into_right_body());
                                    }
                                    Err(BridgeAuthError::Unavailable) => {
                                        let res = HttpResponse::ServiceUnavailable().json(
                                            serde_json::json!({
                                                "error": "Authentication service unavailable"
                                            }),
                                        );
                                        return Ok(ServiceResponse::new(req.into_parts().0, res)
                                            .map_into_right_body());
                                    }
                                    Err(BridgeAuthError::Invalid) => {
                                        let res =
                                            HttpResponse::Unauthorized().json(serde_json::json!({
                                                "error": "Invalid token"
                                            }));
                                        return Ok(ServiceResponse::new(req.into_parts().0, res)
                                            .map_into_right_body());
                                    }
                                }
                            }
                        }
                        let res = HttpResponse::Unauthorized().json(serde_json::json!({
                            "error": "Invalid token"
                        }));
                        return Ok(
                            ServiceResponse::new(req.into_parts().0, res).map_into_right_body()
                        );
                    }
                }
            }

            if let (Some(k_token), Some(kstate)) = (korgan_cookie.as_deref(), korgan_state.as_ref())
            {
                match verify_korgan_eddsa_token(k_token, kstate.get_ref()).await {
                    Ok(claims) => {
                        req.extensions_mut().insert(claims);
                        return forward(req).await;
                    }
                    Err(BridgeAuthError::Revoked) => {
                        let res = HttpResponse::Unauthorized().json(serde_json::json!({
                            "error": "Token has been revoked"
                        }));
                        return Ok(
                            ServiceResponse::new(req.into_parts().0, res).map_into_right_body()
                        );
                    }
                    Err(BridgeAuthError::Unavailable) => {
                        let res = HttpResponse::ServiceUnavailable().json(serde_json::json!({
                            "error": "Authentication service unavailable"
                        }));
                        return Ok(
                            ServiceResponse::new(req.into_parts().0, res).map_into_right_body()
                        );
                    }
                    Err(BridgeAuthError::Invalid) => {
                        let res = HttpResponse::Unauthorized().json(serde_json::json!({
                            "error": "Invalid token"
                        }));
                        return Ok(
                            ServiceResponse::new(req.into_parts().0, res).map_into_right_body()
                        );
                    }
                }
            }

            let res = HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Missing or invalid token"
            }));
            Ok(ServiceResponse::new(req.into_parts().0, res).map_into_right_body())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::should_bypass_auth;

    #[test]
    fn bypass_rejects_traversal() {
        for bad in [
            "/api/v1/../users",
            "/api/v1/users/../../admin",
            "/api/v1/%2e%2e/users",
            "/api/v1/%2E%2E/users",
            "/api/v1/%2e./users",
            "/api/v1/.%2e/users",
            "/docs/%2e%2e/api/users",
            "/api/v1/%2e/users",
            "/api/v1/..%2fusers",
            "/api/v1/%252e%252e/users",
            "/api/v1/%zz/users",
            "/api/v1/%2/users",
            "/api/v1/%00/users",
            "/api/v1//users",
            "//api/v1/users",
            "/api/v1/users?x=1",
        ] {
            assert!(
                !should_bypass_auth(bad),
                "should reject traversal/malformed path: {bad}"
            );
        }
    }

    #[test]
    fn bypass_allows_known_public_paths() {
        assert!(should_bypass_auth("/api/auth/status"));
        assert!(should_bypass_auth("/api/auth/login"));
        assert!(should_bypass_auth("/api/auth/setup/init"));
        assert!(should_bypass_auth("/api/auth/setup/confirm"));
        assert!(should_bypass_auth("/api/auth/logout"));
        assert!(should_bypass_auth("/api/health"));
        assert!(should_bypass_auth("/api/cluster/tunnel"));
        assert!(should_bypass_auth("/api/v1"));
        assert!(should_bypass_auth("/api/v1/auth/login"));
        assert!(should_bypass_auth("/api/v1/users"));
        assert!(should_bypass_auth("/health"));
        assert!(should_bypass_auth("/health/live"));
        assert!(should_bypass_auth("/health/ready"));
        assert!(should_bypass_auth("/metrics"));
        assert!(should_bypass_auth("/.well-known/jwks.json"));
        assert!(should_bypass_auth("/openapi.json"));
        assert!(should_bypass_auth("/api-docs/openapi.json"));
        assert!(should_bypass_auth("/docs"));
        assert!(should_bypass_auth("/docs/"));
        assert!(should_bypass_auth("/docs/index.html"));
    }

    #[test]
    fn bypass_never_allows_korgan() {
        assert!(!should_bypass_auth("/api/korgan/status"));
        assert!(!should_bypass_auth("/api/korgan/anything"));
    }
}
