"""Playwright Chromium CDP Virtual Authenticator helper for real WebAuthn/Passkey tests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from playwright.sync_api import CDPSession, Page


@dataclass
class VirtualAuthenticator:
    """Controls Chromium's CDP CTAP2 virtual authenticator for genuine WebAuthn flows."""

    page: Page
    cdp: CDPSession
    authenticator_id: str

    @classmethod
    def attach(
        cls,
        page: Page,
        *,
        protocol: str = "ctap2",
        transport: str = "internal",
        has_resident_key: bool = True,
        has_user_verification: bool = True,
        is_user_verified: bool = True,
    ) -> "VirtualAuthenticator":
        cdp = page.context.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        res = cdp.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": protocol,
                    "transport": transport,
                    "hasResidentKey": has_resident_key,
                    "hasUserVerification": has_user_verification,
                    "isUserVerified": is_user_verified,
                }
            },
        )
        return cls(page=page, cdp=cdp, authenticator_id=res["authenticatorId"])

    def get_credentials(self) -> list[dict[str, Any]]:
        res = self.cdp.send("WebAuthn.getCredentials", {"authenticatorId": self.authenticator_id})
        return res.get("credentials", [])

    def remove(self) -> None:
        try:
            self.cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": self.authenticator_id})
            self.cdp.send("WebAuthn.disable")
        except Exception:
            pass

    def create_credential_in_browser(self, creation_options_public_key: dict[str, Any]) -> dict[str, Any]:
        """Execute `navigator.credentials.create` inside the page and serialize for `/passkeys/register/finish`."""
        return self.page.evaluate(
            """async (pubKey) => {
                const b64urlToBuf = (str) => {
                    const pad = '='.repeat((4 - (str.length % 4)) % 4);
                    const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
                    const bin = atob(b64);
                    const bytes = new Uint8Array(bin.length);
                    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                    return bytes.buffer;
                };
                const bufToB64url = (buf) => {
                    const bytes = new Uint8Array(buf);
                    let bin = '';
                    for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
                    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
                };

                const options = {
                    publicKey: {
                        ...pubKey,
                        authenticatorSelection: {
                            ...(pubKey.authenticatorSelection || {}),
                            residentKey: 'preferred',
                        },
                        challenge: b64urlToBuf(pubKey.challenge),
                        user: {
                            ...pubKey.user,
                            id: b64urlToBuf(pubKey.user.id),
                        },
                        excludeCredentials: (pubKey.excludeCredentials || []).map(c => ({
                            ...c,
                            id: b64urlToBuf(c.id),
                        })),
                    }
                };
                const cred = await navigator.credentials.create(options);
                const resp = cred.response;
                return {
                    id: cred.id,
                    rawId: bufToB64url(cred.rawId),
                    type: cred.type,
                    response: {
                        attestationObject: bufToB64url(resp.attestationObject),
                        clientDataJSON: bufToB64url(resp.clientDataJSON),
                        transports: resp.getTransports ? resp.getTransports() : [],
                    },
                    clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
                };
            }""",
            creation_options_public_key,
        )

    def get_assertion_in_browser(self, request_options_public_key: dict[str, Any]) -> dict[str, Any]:
        """Execute `navigator.credentials.get` inside the page and serialize for `/passkeys/login/finish`."""
        return self.page.evaluate(
            """async (pubKey) => {
                const b64urlToBuf = (str) => {
                    const pad = '='.repeat((4 - (str.length % 4)) % 4);
                    const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
                    const bin = atob(b64);
                    const bytes = new Uint8Array(bin.length);
                    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                    return bytes.buffer;
                };
                const bufToB64url = (buf) => {
                    const bytes = new Uint8Array(buf);
                    let bin = '';
                    for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
                    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
                };

                const options = {
                    publicKey: {
                        ...pubKey,
                        challenge: b64urlToBuf(pubKey.challenge),
                        allowCredentials: (pubKey.allowCredentials || []).map(c => ({
                            ...c,
                            id: b64urlToBuf(c.id),
                        })),
                    }
                };
                const cred = await navigator.credentials.get(options);
                const resp = cred.response;
                return {
                    id: cred.id,
                    rawId: bufToB64url(cred.rawId),
                    type: cred.type,
                    response: {
                        authenticatorData: bufToB64url(resp.authenticatorData),
                        clientDataJSON: bufToB64url(resp.clientDataJSON),
                        signature: bufToB64url(resp.signature),
                        userHandle: resp.userHandle ? bufToB64url(resp.userHandle) : null,
                    },
                    clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
                };
            }""",
            request_options_public_key,
        )
