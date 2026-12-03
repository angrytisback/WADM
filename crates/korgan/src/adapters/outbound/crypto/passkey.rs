//! WebAuthn / FIDO2 Passkey adapter implementation using `webauthn-rs`.

use std::sync::Arc;
use url::Url;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, DiscoverableAuthentication, DiscoverableKey,
    Passkey as WebauthnPasskey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn, WebauthnBuilder,
};

use crate::domain::entities::Passkey;
use crate::domain::value_objects::UserId;
use crate::ports::errors::PortError;
use crate::ports::services::WebAuthnService;

/// Outbound adapter wrapping `webauthn-rs` to conduct WebAuthn ceremonies.
#[derive(Clone)]
pub struct WebauthnRsAdapter {
    webauthn: Arc<Webauthn>,
}

impl std::fmt::Debug for WebauthnRsAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebauthnRsAdapter").finish_non_exhaustive()
    }
}

impl WebauthnRsAdapter {
    /// Constructs a new [`WebauthnRsAdapter`] from relying party configuration with a single origin.
    ///
    /// # Errors
    ///
    /// Returns a [`PortError`] if the origin cannot be parsed or Relying Party setup fails.
    pub fn new(rp_id: &str, rp_origin: &str) -> Result<Self, PortError> {
        Self::new_with_origins(rp_id, &[rp_origin])
    }

    /// Constructs a new [`WebauthnRsAdapter`] supporting one or more allowed Relying Party origins.
    ///
    /// # Errors
    ///
    /// Returns a [`PortError`] if `origins` is empty, any origin cannot be parsed,
    /// or Relying Party setup fails.
    pub fn new_with_origins(rp_id: &str, origins: &[&str]) -> Result<Self, PortError> {
        let Some((first_origin, additional_origins)) = origins.split_first() else {
            return Err(PortError::external_service(
                "webauthn",
                "at least one WebAuthn origin must be configured",
                None,
            ));
        };

        let first_url = Url::parse(first_origin).map_err(|e| {
            PortError::external_service(
                "webauthn",
                format!("failed to parse rp_origin '{first_origin}': {e}"),
                None,
            )
        })?;

        let mut builder = WebauthnBuilder::new(rp_id, &first_url).map_err(|e| {
            PortError::external_service(
                "webauthn",
                format!("failed to initialize WebauthnBuilder: {e}"),
                None,
            )
        })?;

        for extra_origin in additional_origins {
            let extra_url = Url::parse(extra_origin).map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to parse allowed WebAuthn origin '{extra_origin}': {e}"),
                    None,
                )
            })?;
            builder = builder.append_allowed_origin(&extra_url);
        }

        let webauthn = builder.build().map_err(|e| {
            PortError::external_service(
                "webauthn",
                format!("failed to build Webauthn instance: {e}"),
                None,
            )
        })?;

        Ok(Self {
            webauthn: Arc::new(webauthn),
        })
    }
}

impl WebAuthnService for WebauthnRsAdapter {
    fn start_registration(
        &self,
        user_id: &UserId,
        username: &str,
        existing_passkeys: &[Passkey],
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), PortError> {
        let exclude_credentials = if existing_passkeys.is_empty() {
            None
        } else {
            let ids: Vec<_> = existing_passkeys
                .iter()
                .map(|p| p.credential_id.clone().into())
                .collect();
            Some(ids)
        };

        let user_uuid = user_id.as_uuid();
        let (ccr, reg_state) = self
            .webauthn
            .start_passkey_registration(user_uuid, username, username, exclude_credentials)
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to start passkey registration: {e}"),
                    None,
                )
            })?;

        let mut ccr_json = serde_json::to_value(&ccr).map_err(|e| {
            PortError::external_service(
                "webauthn",
                format!("failed to serialize passkey registration challenge: {e}"),
                None,
            )
        })?;
        if let Some(public_key) = ccr_json
            .get_mut("publicKey")
            .and_then(serde_json::Value::as_object_mut)
        {
            let selection = public_key
                .entry("authenticatorSelection")
                .or_insert_with(|| serde_json::json!({}));
            if let Some(sel_obj) = selection.as_object_mut() {
                sel_obj.insert(
                    "residentKey".to_string(),
                    serde_json::Value::String("required".to_string()),
                );
                sel_obj.insert(
                    "requireResidentKey".to_string(),
                    serde_json::Value::Bool(true),
                );
            }
        }
        let ccr: CreationChallengeResponse = serde_json::from_value(ccr_json).map_err(|e| {
            PortError::external_service(
                "webauthn",
                format!("failed to reconstruct passkey registration challenge: {e}"),
                None,
            )
        })?;

        Ok((ccr, reg_state))
    }

    fn finish_registration(
        &self,
        reg_response: &RegisterPublicKeyCredential,
        reg_state: &PasskeyRegistration,
    ) -> Result<WebauthnPasskey, PortError> {
        let passkey = self
            .webauthn
            .finish_passkey_registration(reg_response, reg_state)
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to finish passkey registration: {e}"),
                    None,
                )
            })?;

        // Defence in depth, symmetrical to the login check: a passkey that was enrolled
        // without user verification could later only ever be used as a single possession
        // factor, so refuse to store it whatever the library policy says.
        if !registered_credential_is_user_verified(&passkey) {
            return Err(PortError::security(
                "passkey registration without user verification is not accepted",
            ));
        }
        Ok(passkey)
    }

    fn start_discoverable_login(
        &self,
    ) -> Result<(RequestChallengeResponse, DiscoverableAuthentication), PortError> {
        self.webauthn
            .start_discoverable_authentication()
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to start discoverable passkey authentication: {e}"),
                    None,
                )
            })
    }

    fn finish_discoverable_login(
        &self,
        auth_response: &PublicKeyCredential,
        auth_state: DiscoverableAuthentication,
        candidate_passkeys: &[Passkey],
    ) -> Result<(AuthenticationResult, WebauthnPasskey), PortError> {
        let creds: Vec<DiscoverableKey> = candidate_passkeys
            .iter()
            .filter_map(|p| {
                match serde_json::from_value::<WebauthnPasskey>(p.passkey_json.clone()) {
                    Ok(parsed) => Some(DiscoverableKey::from(parsed)),
                    Err(e) => {
                        tracing::warn!(
                            passkey_id = %p.id,
                            user_id = %p.user_id,
                            error = %e,
                            "skipping corrupted passkey_json during discoverable login"
                        );
                        None
                    }
                }
            })
            .collect();

        if creds.is_empty() {
            return Err(PortError::not_found("Passkey"));
        }

        let auth_result = self
            .webauthn
            .finish_discoverable_authentication(auth_response, auth_state, &creds)
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to finish discoverable passkey authentication: {e}"),
                    None,
                )
            })?;

        // Defence in depth: the ceremony is started with user verification required, but a
        // passkey session is treated as a multi-factor login (possession + biometric/PIN), so
        // never accept an assertion that does not prove it, whatever the library policy says.
        require_user_verification(auth_result.user_verified())?;

        // Locate and update the matched passkey
        let mut matched = None;
        for pk in candidate_passkeys {
            if let Ok(mut parsed) =
                serde_json::from_value::<WebauthnPasskey>(pk.passkey_json.clone())
                && parsed.cred_id().as_slice() == auth_result.cred_id().as_slice()
            {
                if parsed.update_credential(&auth_result) == Some(true) {
                    tracing::debug!(
                        passkey_id = %pk.id,
                        "updated passkey credential counter/backup state"
                    );
                }
                matched = Some(parsed);
                break;
            }
        }

        let passkey = matched.ok_or_else(|| PortError::not_found("Passkey"))?;

        Ok((auth_result, passkey))
    }
}

/// Whether the credential recorded at registration was created with user verification.
///
/// Read from the serialised form (the library keeps the flag in a private field). Anything
/// unexpected - a missing or non-boolean field after a library upgrade - counts as "not
/// verified", so the check fails closed and the fixture test below flags the change in CI.
fn registered_credential_is_user_verified(passkey: &WebauthnPasskey) -> bool {
    serde_json::to_value(passkey)
        .ok()
        .and_then(|v| v.get("cred")?.get("user_verified")?.as_bool())
        .unwrap_or(false)
}

/// Rejects an assertion whose authenticator did not perform user verification.
fn require_user_verification(user_verified: bool) -> Result<(), PortError> {
    if user_verified {
        Ok(())
    } else {
        Err(PortError::security(
            "passkey assertion without user verification is not accepted",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assertions_without_user_verification_are_rejected() {
        assert!(require_user_verification(true).is_ok());
        assert!(matches!(
            require_user_verification(false),
            Err(PortError::Cryptography(_))
        ));
    }

    #[test]
    fn invalid_origin_returns_error() {
        let adapter = WebauthnRsAdapter::new("localhost", "not a url");
        assert!(adapter.is_err());
    }

    #[test]
    fn valid_origin_constructs_adapter() {
        let adapter = WebauthnRsAdapter::new("localhost", "http://localhost:8080");
        assert!(adapter.is_ok());
    }

    #[test]
    fn start_registration_creates_challenge_and_serializes()
    -> Result<(), Box<dyn std::error::Error>> {
        let adapter = WebauthnRsAdapter::new("localhost", "http://localhost:8080")?;
        let user_id = UserId::new();
        let (chal, reg_state) = adapter.start_registration(&user_id, "testuser", &[])?;

        assert!(!chal.public_key.challenge.is_empty());
        let chal_json = serde_json::to_value(&chal)?;
        let selection = chal_json
            .pointer("/publicKey/authenticatorSelection")
            .ok_or("missing authenticatorSelection")?;
        assert_eq!(
            selection.get("residentKey").and_then(|v| v.as_str()),
            Some("required")
        );
        assert_eq!(
            selection
                .get("requireResidentKey")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );

        // Verify serializability for Redis challenge caching
        let serialized = serde_json::to_string(&reg_state)?;
        let deserialized: PasskeyRegistration = serde_json::from_str(&serialized)?;
        assert_eq!(
            serde_json::to_string(&reg_state)?,
            serde_json::to_string(&deserialized)?
        );
        Ok(())
    }

    #[test]
    fn start_discoverable_login_creates_challenge_and_serializes()
    -> Result<(), Box<dyn std::error::Error>> {
        let adapter = WebauthnRsAdapter::new("localhost", "http://localhost:8080")?;
        let (chal, auth_state) = adapter.start_discoverable_login()?;

        assert!(!chal.public_key.challenge.is_empty());

        // Verify serializability for Redis challenge caching
        let serialized = serde_json::to_string(&auth_state)?;
        let deserialized: DiscoverableAuthentication = serde_json::from_str(&serialized)?;
        assert_eq!(
            serde_json::to_string(&auth_state)?,
            serde_json::to_string(&deserialized)?
        );
        Ok(())
    }

    #[test]
    fn registered_credential_user_verification_flag_is_read_and_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = |verified: bool| {
            serde_json::json!({
                "cred": {
                    "cred_id": "uZcVDBVS68E_MtAgeQpElJxldF_6cY9sSvbWqx_qRh8wiu42lyRBRmh5yFeD_r9k130dMbFHBHI9RTFgdJQIzQ",
                    "cred": {
                        "type_": "ES256",
                        "key": { "EC_EC2": {
                            "curve": "SECP256R1",
                            "x": [194,126,127,109,252,23,131,21,252,6,223,99,44,254,140,27,230,17,94,5,133,28,104,41,144,69,171,149,161,26,200,243],
                            "y": [143,123,183,156,24,178,21,248,117,159,162,69,171,52,188,252,26,59,6,47,103,92,19,58,117,103,249,0,219,8,95,196]
                        } }
                    },
                    "counter": 0,
                    "user_verified": verified,
                    "backup_eligible": false,
                    "backup_state": false,
                    "registration_policy": "required",
                    "extensions": { "cred_protect": "NotRequested", "hmac_create_secret": "NotRequested" },
                    "attestation": { "data": { "None": null }, "metadata": "None" },
                    "attestation_format": "None"
                }
            })
        };
        let verified: WebauthnPasskey = serde_json::from_value(fixture(true))?;
        let unverified: WebauthnPasskey = serde_json::from_value(fixture(false))?;
        assert!(registered_credential_is_user_verified(&verified));
        assert!(!registered_credential_is_user_verified(&unverified));
        Ok(())
    }

    #[test]
    fn passkey_and_auth_result_roundtrip_from_json() {
        let ser_auth_result = serde_json::json!({
            "cred_id": "uZcVDBVS68E_MtAgeQpElJxldF_6cY9sSvbWqx_qRh8wiu42lyRBRmh5yFeD_r9k130dMbFHBHI9RTFgdJQIzQ",
            "needs_update": false,
            "user_verified": true,
            "backup_state": false,
            "backup_eligible": false,
            "counter": 3,
            "extensions": {}
        });
        let auth_res: Result<AuthenticationResult, _> = serde_json::from_value(ser_auth_result);
        assert!(
            auth_res.is_ok(),
            "failed to parse auth_res: {:?}",
            auth_res.err()
        );

        let ser_passkey = serde_json::json!({
            "cred": {
                "cred_id": "uZcVDBVS68E_MtAgeQpElJxldF_6cY9sSvbWqx_qRh8wiu42lyRBRmh5yFeD_r9k130dMbFHBHI9RTFgdJQIzQ",
                "cred": {
                    "type_": "ES256",
                    "key": {
                        "EC_EC2": {
                            "curve": "SECP256R1",
                            "x": [194,126,127,109,252,23,131,21,252,6,223,99,44,254,140,27,230,17,94,5,133,28,104,41,144,69,171,149,161,26,200,243],
                            "y": [143,123,183,156,24,178,21,248,117,159,162,69,171,52,188,252,26,59,6,47,103,92,19,58,117,103,249,0,219,8,95,196]
                        }
                    }
                },
                "counter": 2,
                "user_verified": false,
                "backup_eligible": false,
                "backup_state": false,
                "registration_policy": "preferred",
                "extensions": {
                    "cred_protect": "NotRequested",
                    "hmac_create_secret": "NotRequested"
                },
                "attestation": {
                    "data": { "None": null },
                    "metadata": "None"
                },
                "attestation_format": "None"
            }
        });
        let passkey: Result<WebauthnPasskey, _> = serde_json::from_value(ser_passkey);
        assert!(
            passkey.is_ok(),
            "failed to parse passkey: {:?}",
            passkey.err()
        );
    }
}
