"""Tier 1 Feature Coverage: F6 (Auth/WS-Ticket), F7 (OAuth2), F8 (Passkeys), F9 (Password/MFA), F10 (Sessions/KVKK)."""

from __future__ import annotations

import os
import urllib.parse

import httpx
import pytest

from conftest import unique_email, unique_username
from lib.assertions import assert_uuid, generate_ephemeral_ec_p256_pkcs8_pem
from lib.client import KorganClient, parse_set_cookie_attrs, register_verify_and_login
from lib.server import DEFAULT_PORT, WadmServer
from lib.totp import generate_totp
from lib.webauthn_cdp import VirtualAuthenticator

pytestmark = pytest.mark.tier1


# ---------------------------------------------------------------------------
# F6: Korgan Auth, Session & WS-Ticket Routes (8 cases)
# ---------------------------------------------------------------------------


def test_t1_f6_01_register_returns_201_unverified(server: WadmServer) -> None:
    email = unique_email("reg")
    username = unique_username("reg")
    client = KorganClient(server.base_url)
    try:
        resp = client.register(email=email, password="RegisterPass!2026", username=username)
        assert resp.status_code == 201
        body = resp.json()
        assert_uuid(body["user_id"], require_v7=True)
        assert body["email"] == email.lower()
        assert body["status"] == "unverified"
        assert body["verification_required"] is True
    finally:
        client.close()


def test_t1_f6_02_login_cli_returns_bearer_tokens(server: WadmServer) -> None:
    email = unique_email("login")
    client, data = register_verify_and_login(server, email=email, password="LoginPass!2026")
    try:
        login = data["login"]
        assert login["token_type"] == "Bearer"
        assert isinstance(login["access_token"], str) and login["access_token"].count(".") == 2
        assert isinstance(login["refresh_token"], str) and len(login["refresh_token"]) >= 20
        assert login["expires_in"] > 0
        assert_uuid(login["session_id"], require_v7=True)
    finally:
        client.close()


def test_t1_f6_03_mfa_verify_exchanges_ticket_and_totp(server: WadmServer) -> None:
    email = unique_email("mfaverify")
    password = "MfaVerifyPass!2026"
    client, _ = register_verify_and_login(server, email=email, password=password)
    try:
        setup = client.request("POST", "/api/v1/mfa/setup")
        assert setup.status_code == 200
        secret = setup.json()["secret"]
        en = client.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)})
        assert en.status_code == 200
        backup_codes = en.json().get("backup_codes", [])
        client.logout()

        chal = client.login(email=email, password=password, store_tokens=False)
        assert chal.status_code == 200
        ticket = chal.json()["mfa_ticket"]
        code = backup_codes[0] if backup_codes else generate_totp(secret)
        fin = client.mfa_verify(mfa_ticket=ticket, code=code)
        assert fin.status_code == 200
        assert "access_token" in fin.json()
    finally:
        client.close()


def test_t1_f6_04_refresh_rotates_tokens_cli_and_web(server: WadmServer) -> None:
    email = unique_email("refresh")
    password = "RefreshPass!2026"
    c_cli, data = register_verify_and_login(server, email=email, password=password, client_type="cli")
    try:
        old_ref = data["login"]["refresh_token"]
        r1 = c_cli.refresh()
        assert r1.status_code == 200
        assert r1.json()["refresh_token"] != old_ref
    finally:
        c_cli.close()

    c_web = KorganClient(server.base_url, client_type="web", origin=server.base_url)
    try:
        l_web = c_web.login(email=email, password=password)
        assert l_web.status_code == 200
        old_cookie_ref = c_web.cookies["__Host-refresh_token"]
        r_web = c_web.refresh()
        assert r_web.status_code == 200
        assert c_web.cookies["__Host-refresh_token"] != old_cookie_ref
    finally:
        c_web.close()


def test_t1_f6_05_verify_email_activates_account(server: WadmServer) -> None:
    email = unique_email("ver")
    client = KorganClient(server.base_url)
    try:
        assert client.register(email=email, password="VerifyPass!2026").status_code == 201
        tok = server.wait_for_email_token(recipient=email, kind="verify")
        ver = client.verify_email(tok)
        assert ver.status_code == 200
        assert "message" in ver.json()
        assert client.login(email=email, password="VerifyPass!2026").status_code == 200
    finally:
        client.close()


def test_t1_f6_06_logout_revokes_session_and_clears_web_cookies(server: WadmServer) -> None:
    email = unique_email("logout")
    password = "LogoutPass!2026"
    c_cli, _ = register_verify_and_login(server, email=email, password=password)
    c_cli.close()

    c_web = KorganClient(server.base_url, client_type="web", origin=server.base_url)
    try:
        assert c_web.login(email=email, password=password).status_code == 200
        assert "__Host-access_token" in c_web.cookies
        out = c_web.logout()
        assert out.status_code == 204
        assert "__Host-access_token" not in c_web.cookies
        assert "__Host-refresh_token" not in c_web.cookies
    finally:
        c_web.close()


def test_t1_f6_07_ws_ticket_issued_for_authenticated_user(server: WadmServer) -> None:
    client, _ = register_verify_and_login(server, email=unique_email("wst"), password="WsTicket!2026")
    try:
        resp = client.request("POST", "/api/v1/auth/ws-ticket")
        assert resp.status_code == 200
        body = resp.json()
        assert isinstance(body["ticket"], str) and len(body["ticket"]) >= 16
        assert body["expires_in"] == 15
    finally:
        client.close()


def test_t1_f6_08_ws_ticket_verify_consumes_once(server: WadmServer) -> None:
    client, data = register_verify_and_login(server, email=unique_email("wsv"), password="WsVerify!2026")
    try:
        t_resp = client.request("POST", "/api/v1/auth/ws-ticket")
        assert t_resp.status_code == 200
        ticket = t_resp.json()["ticket"]
        gw_secret = os.environ.get("KORGAN__AUTH__WS_GATEWAY_SECRET", "e2e-gateway-secret-0123456789abcdef")
        ver = client.request(
            "POST",
            "/api/v1/auth/ws-ticket/verify",
            json={"ticket": ticket},
            headers={"X-Gateway-Secret": gw_secret},
            use_auth=False,
        )
        assert ver.status_code == 200
        payload = ver.json()
        assert payload["sub"] == data["register"]["user_id"]
        assert payload["sid"] == data["login"]["session_id"]
        assert payload["role"] in ("user", "admin", "superadmin")
    finally:
        client.close()


# ---------------------------------------------------------------------------
# F7: Korgan OAuth2 Routes (5 cases)
# ---------------------------------------------------------------------------


def _assert_oauth_url_or_disabled_contract(
    server: WadmServer, provider: str, expected_samesite: str
) -> None:
    client = KorganClient(server.base_url, client_type="web")
    try:
        resp = client.request("GET", f"/api/v1/auth/oauth/{provider}/url", use_auth=False)
        if resp.status_code == 200:
            body = resp.json()
            assert "url" in body and "state" in body
            set_cookies = resp.headers.get_list("set-cookie")
            parsed = {n: attrs for raw in set_cookies for n, _, attrs in [parse_set_cookie_attrs(raw)]}
            assert "__Host-oauth_state" in parsed
            assert str(parsed["__Host-oauth_state"].get("samesite", "")).lower() == expected_samesite
        else:
            # If provider disabled in default env, must still be structured RFC 9457 (never 500)
            assert resp.status_code in (400, 422, 503), f"Unexpected status {resp.status_code}: {resp.text}"
            assert "application/problem+json" in resp.headers.get("content-type", "")
    finally:
        client.close()


def test_t1_f7_01_oauth_google_url(server: WadmServer) -> None:
    _assert_oauth_url_or_disabled_contract(server, "google", "lax")


def test_t1_f7_02_oauth_github_url(server: WadmServer) -> None:
    _assert_oauth_url_or_disabled_contract(server, "github", "lax")


@pytest.mark.lifecycle
def test_t1_f7_03_oauth_apple_url_samesite_none(server: WadmServer) -> None:
    if server.external:
        pytest.skip("OAuth provider config override requires self-managed mode")
    apple_pem = generate_ephemeral_ec_p256_pkcs8_pem()
    with server.swap_isolated(
        port=DEFAULT_PORT,
        extra_env={
            "KORGAN__OAUTH__APPLE__ENABLED": "true",
            "KORGAN__OAUTH__APPLE__CLIENT_ID": "com.example.wadm.web",
            "KORGAN__OAUTH__APPLE__TEAM_ID": "TEAM123456",
            "KORGAN__OAUTH__APPLE__KEY_ID": "KEY1234567",
            "KORGAN__OAUTH__APPLE__PRIVATE_KEY_PEM": apple_pem,
            "KORGAN__OAUTH__APPLE__REDIRECT_URI": f"http://localhost:{DEFAULT_PORT}/api/v1/auth/oauth/apple/callback",
        },
    ) as custom:
        client = KorganClient(custom.base_url, client_type="web")
        try:
            resp = client.request("GET", "/api/v1/auth/oauth/apple/url", use_auth=False)
            assert resp.status_code == 200, f"Apple OAuth URL failed: {resp.status_code} {resp.text}"
            body = resp.json()
            assert "url" in body and "state" in body
            assert "response_mode=form_post" in body["url"]
            set_cookies = resp.headers.get_list("set-cookie")
            parsed = {n: attrs for raw in set_cookies for n, _, attrs in [parse_set_cookie_attrs(raw)]}
            assert "__Host-oauth_state" in parsed
            attrs = parsed["__Host-oauth_state"]
            assert str(attrs.get("samesite", "")).lower() == "none"
            assert attrs.get("httponly") is True
            assert attrs.get("secure") is True
            assert attrs.get("path") == "/"
        finally:
            client.close()


@pytest.mark.lifecycle
def test_t1_f7_04_oauth_google_url_and_callback_when_enabled(server: WadmServer) -> None:
    if server.external:
        pytest.skip("OAuth provider config override requires self-managed mode")
    with server.swap_isolated(
        port=DEFAULT_PORT,
        extra_env={
            "KORGAN__OAUTH__GOOGLE__ENABLED": "true",
            "KORGAN__OAUTH__GOOGLE__CLIENT_ID": "test-google-client-id",
            "KORGAN__OAUTH__GOOGLE__CLIENT_SECRET": "test-google-client-secret",
            "KORGAN__OAUTH__GOOGLE__REDIRECT_URI": f"http://localhost:{DEFAULT_PORT}/api/v1/auth/oauth/google/callback",
        },
    ) as custom:
        client = KorganClient(custom.base_url, client_type="web")
        try:
            url_resp = client.request("GET", "/api/v1/auth/oauth/google/url", use_auth=False)
            assert url_resp.status_code == 200
            set_cookies = url_resp.headers.get_list("set-cookie")
            parsed = {n: attrs for raw in set_cookies for n, _, attrs in [parse_set_cookie_attrs(raw)]}
            assert str(parsed["__Host-oauth_state"].get("samesite", "")).lower() == "lax"
            state = url_resp.json()["state"]
            assert "__Host-oauth_state" in client.cookies
            # Callback with valid state & dummy code attempts provider exchange (401/500 on mock/offline exchange, never 403 CSRF) and clears cookie
            cb = client.request(
                "GET",
                "/api/v1/auth/oauth/google/callback",
                params={"code": "dummy_auth_code", "state": state},
                use_auth=False,
            )
            assert cb.status_code != 403, f"Google OAuth callback unexpectedly returned 403: {cb.text}"
            assert cb.status_code in (200, 401, 500, 502, 503), (
                f"Expected 200/401/500/502/503 on Google OAuth callback, got {cb.status_code}: {cb.text}"
            )
            if cb.status_code >= 400:
                assert "application/problem+json" in cb.headers.get("content-type", "")
                assert cb.json().get("code") != "AUTH_FORBIDDEN"
            assert "__Host-oauth_state" not in client.cookies
        finally:
            client.close()


@pytest.mark.lifecycle
def test_t1_f7_05_oauth_apple_form_post_origin_exempt(server: WadmServer) -> None:
    if server.external:
        pytest.skip("OAuth provider config override requires self-managed mode")
    apple_pem = generate_ephemeral_ec_p256_pkcs8_pem()
    with server.swap_isolated(
        port=DEFAULT_PORT,
        extra_env={
            "KORGAN__OAUTH__APPLE__ENABLED": "true",
            "KORGAN__OAUTH__APPLE__CLIENT_ID": "com.example.wadm.web",
            "KORGAN__OAUTH__APPLE__TEAM_ID": "TEAM123456",
            "KORGAN__OAUTH__APPLE__KEY_ID": "KEY1234567",
            "KORGAN__OAUTH__APPLE__PRIVATE_KEY_PEM": apple_pem,
            "KORGAN__OAUTH__APPLE__REDIRECT_URI": f"http://localhost:{DEFAULT_PORT}/api/v1/auth/oauth/apple/callback",
        },
    ) as custom:
        client = KorganClient(custom.base_url, client_type="web")
        try:
            url_resp = client.request("GET", "/api/v1/auth/oauth/apple/url", use_auth=False)
            assert url_resp.status_code == 200, f"Apple OAuth URL failed: {url_resp.status_code} {url_resp.text}"
            set_cookies = url_resp.headers.get_list("set-cookie")
            parsed = {n: attrs for raw in set_cookies for n, _, attrs in [parse_set_cookie_attrs(raw)]}
            assert str(parsed["__Host-oauth_state"].get("samesite", "")).lower() == "none"

            state = url_resp.json()["state"]
            form_body = urllib.parse.urlencode({"code": "apple_dummy_code", "state": state})
            cb = client.request(
                "POST",
                "/api/v1/auth/oauth/apple/callback",
                data=form_body,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "https://appleid.apple.com",
                },
                use_auth=False,
            )
            # Must NOT fail Origin CSRF middleware (403 "request origin is not allowed") or state check (403)
            assert cb.status_code != 403, f"Apple form_post unexpectedly returned 403: {cb.text}"
            assert cb.status_code in (200, 401, 500, 502, 503), (
                f"Apple form_post blocked unexpectedly: {cb.status_code} {cb.text}"
            )
            if cb.status_code >= 400:
                assert "application/problem+json" in cb.headers.get("content-type", "")
                assert cb.json().get("code") != "AUTH_FORBIDDEN"
            assert "__Host-oauth_state" not in client.cookies
        finally:
            client.close()


# ---------------------------------------------------------------------------
# F8: Korgan Passkeys / WebAuthn Routes (5 cases)
# ---------------------------------------------------------------------------


@pytest.mark.browser
def test_t1_f8_01_passkeys_register_start(server: WadmServer) -> None:
    client, _ = register_verify_and_login(server, email=unique_email("pkstart"), password="PasskeyStart!2026")
    try:
        resp = client.request("POST", "/api/v1/auth/passkeys/register/start")
        assert resp.status_code == 200
        body = resp.json()
        assert_uuid(body["challenge_id"])
        assert "publicKey" in body["options"]
        assert len(body["options"]["publicKey"]["challenge"]) > 10
    finally:
        client.close()


@pytest.mark.browser
def test_t1_f8_02_passkeys_register_finish_cdp(
    server: WadmServer, webauthn_page: tuple
) -> None:
    page, vauth = webauthn_page
    client, _ = register_verify_and_login(server, email=unique_email("pkfin"), password="PasskeyFinish!2026")
    try:
        start = client.request("POST", "/api/v1/auth/passkeys/register/start").json()
        credential = vauth.create_credential_in_browser(start["options"]["publicKey"])
        fin = client.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": start["challenge_id"], "name": "CDP TouchID", "credential": credential},
        )
        assert fin.status_code == 201, f"Passkey register finish failed: {fin.status_code} {fin.text}"
        body = fin.json()
        assert_uuid(body["id"])
        assert body["name"] == "CDP TouchID"
    finally:
        client.close()


def test_t1_f8_03_passkeys_login_start(server: WadmServer) -> None:
    resp = httpx.post(f"{server.base_url}/api/v1/auth/passkeys/login/start", timeout=5.0)
    assert resp.status_code == 200
    body = resp.json()
    assert_uuid(body["challenge_id"])
    assert len(body["options"]["publicKey"]["challenge"]) > 10


@pytest.mark.browser
def test_t1_f8_04_passkeys_login_finish_cdp_grants_stepup(
    server: WadmServer, webauthn_page: tuple
) -> None:
    page, vauth = webauthn_page
    client, _ = register_verify_and_login(server, email=unique_email("pklogin"), password="PasskeyLogin!2026")
    try:
        reg_start = client.request("POST", "/api/v1/auth/passkeys/register/start").json()
        reg_cred = vauth.create_credential_in_browser(reg_start["options"]["publicKey"])
        assert (
            client.request(
                "POST",
                "/api/v1/auth/passkeys/register/finish",
                json={"challenge_id": reg_start["challenge_id"], "name": "Primary Key", "credential": reg_cred},
            ).status_code
            == 201
        )
        client.logout()

        login_start = client.request("POST", "/api/v1/auth/passkeys/login/start", use_auth=False).json()
        assertion = vauth.get_assertion_in_browser(login_start["options"]["publicKey"])
        login_fin = client.request(
            "POST",
            "/api/v1/auth/passkeys/login/finish",
            json={"challenge_id": login_start["challenge_id"], "credential": assertion},
            use_auth=False,
        )
        assert login_fin.status_code == 200, f"Passkey login finish failed: {login_fin.status_code} {login_fin.text}"
        client.access_token = login_fin.json()["access_token"]
        # Step-Up endpoint must accept passkey amr
        exp = client.request("GET", "/api/v1/users/me/export")
        assert exp.status_code == 200
    finally:
        client.close()


@pytest.mark.browser
def test_t1_f8_05_passkeys_list_and_delete(
    server: WadmServer, webauthn_page: tuple
) -> None:
    page, vauth = webauthn_page
    client, _ = register_verify_and_login(server, email=unique_email("pkdel"), password="PasskeyDel!2026")
    try:
        reg_start = client.request("POST", "/api/v1/auth/passkeys/register/start").json()
        print("\nDEBUG REG START:", reg_start)
        reg_cred = vauth.create_credential_in_browser(reg_start["options"]["publicKey"])
        fin = client.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": reg_start["challenge_id"], "name": "Temp Key", "credential": reg_cred},
        )
        assert fin.status_code == 201
        pk_id = fin.json()["id"]

        lst = client.request("GET", "/api/v1/users/me/passkeys")
        assert lst.status_code == 200
        assert any(item["id"] == pk_id for item in lst.json())

        # Re-auth via passkey so StepUpUser is satisfied when passkey exists
        l_start = client.request("POST", "/api/v1/auth/passkeys/login/start", use_auth=False).json()
        assertion = vauth.get_assertion_in_browser(l_start["options"]["publicKey"])
        l_fin = client.request(
            "POST",
            "/api/v1/auth/passkeys/login/finish",
            json={"challenge_id": l_start["challenge_id"], "credential": assertion},
            use_auth=False,
        )
        assert l_fin.status_code == 200
        client.access_token = l_fin.json()["access_token"]

        dele = client.request("DELETE", f"/api/v1/users/me/passkeys/{pk_id}")
        assert dele.status_code == 204
        lst2 = client.request("GET", "/api/v1/users/me/passkeys").json()
        assert all(item["id"] != pk_id for item in lst2)
    finally:
        client.close()


# ---------------------------------------------------------------------------
# F9: Korgan Password & MFA Routes (6 cases)
# ---------------------------------------------------------------------------


def test_t1_f9_01_password_forgot_returns_200_and_emits_token(server: WadmServer) -> None:
    email = unique_email("forgot")
    client, _ = register_verify_and_login(server, email=email, password="ForgotPass!2026")
    try:
        resp = client.request("POST", "/api/v1/password/forgot", json={"email": email}, use_auth=False)
        assert resp.status_code == 200
        assert "message" in resp.json()
        tok = server.wait_for_email_token(recipient=email, kind="reset")
        assert len(tok) >= 16
    finally:
        client.close()


def test_t1_f9_02_password_reset_updates_password(server: WadmServer) -> None:
    email = unique_email("reset")
    client, _ = register_verify_and_login(server, email=email, password="OldResetPass!2026")
    try:
        assert client.request("POST", "/api/v1/password/forgot", json={"email": email}, use_auth=False).status_code == 200
        tok = server.wait_for_email_token(recipient=email, kind="reset")
        r = client.request(
            "POST",
            "/api/v1/password/reset",
            json={"token": tok, "new_password": "NewResetPass!2026"},
            use_auth=False,
        )
        assert r.status_code == 200
        assert client.login(email=email, password="NewResetPass!2026").status_code == 200
    finally:
        client.close()


def test_t1_f9_03_password_change_updates_password(server: WadmServer) -> None:
    email = unique_email("chg")
    old_pwd = "OldChangePass!2026"
    new_pwd = "NewChangePass!2026"
    client, _ = register_verify_and_login(server, email=email, password=old_pwd)
    try:
        r = client.request(
            "POST",
            "/api/v1/password/change",
            json={"current_password": old_pwd, "new_password": new_pwd},
        )
        assert r.status_code == 200
        client.logout()
        assert client.login(email=email, password=new_pwd).status_code == 200
    finally:
        client.close()


def test_t1_f9_04_mfa_setup_returns_secret_and_svg(server: WadmServer) -> None:
    client, _ = register_verify_and_login(server, email=unique_email("mfasetup"), password="MfaSetup!2026")
    try:
        resp = client.request("POST", "/api/v1/mfa/setup")
        assert resp.status_code == 200
        body = resp.json()
        assert len(body["secret"]) >= 16
        assert "<svg" in body["qr_code_svg"].lower()
    finally:
        client.close()


def test_t1_f9_05_mfa_enable_returns_10_backup_codes(server: WadmServer) -> None:
    client, _ = register_verify_and_login(server, email=unique_email("mfaen"), password="MfaEnable!2026")
    try:
        secret = client.request("POST", "/api/v1/mfa/setup").json()["secret"]
        resp = client.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)})
        assert resp.status_code == 200
        codes = resp.json()["backup_codes"]
        assert isinstance(codes, list) and len(codes) == 10
        assert len(set(codes)) == 10
    finally:
        client.close()


def test_t1_f9_06_mfa_disable_clears_mfa_enabled(server: WadmServer) -> None:
    pwd = "MfaDisable!2026"
    email = unique_email("mfadis")
    client, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        secret = client.request("POST", "/api/v1/mfa/setup").json()["secret"]
        resp_en = client.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)})
        assert resp_en.status_code == 200
        backup_code = resp_en.json()["backup_codes"][0]

        # StepUpUser requires fresh MFA authentication after MFA is enabled
        client.logout()
        chal = client.login(email=email, password=pwd, store_tokens=False)
        ticket = chal.json()["mfa_ticket"]
        fin = client.mfa_verify(mfa_ticket=ticket, code=backup_code)
        assert fin.status_code == 200

        dis = client.request("POST", "/api/v1/mfa/disable", json={"current_password": pwd})
        assert dis.status_code == 200
        me = client.request("GET", "/api/v1/users/me").json()
        assert me["mfa_enabled"] is False
    finally:
        client.close()


# ---------------------------------------------------------------------------
# F10: Korgan Sessions, Profile & KVKK/GDPR Routes (8 cases)
# ---------------------------------------------------------------------------


def test_t1_f10_01_list_sessions_marks_current(server: WadmServer) -> None:
    client, data = register_verify_and_login(
        server, email=unique_email("sesslist"), password="SessList!2026", device_name="Workstation-1"
    )
    try:
        resp = client.request("GET", "/api/v1/sessions")
        assert resp.status_code == 200
        sessions = resp.json()
        assert len(sessions) >= 1
        current = [s for s in sessions if s["is_current"]]
        assert len(current) == 1
        assert current[0]["id"] == data["login"]["session_id"]
        assert current[0]["device_name"] == "Workstation-1"
    finally:
        client.close()


def test_t1_f10_02_revoke_single_session(server: WadmServer) -> None:
    email = unique_email("sessone")
    pwd = "SessOne!2026"
    c1, _ = register_verify_and_login(server, email=email, password=pwd, device_name="Primary")
    c2 = KorganClient(server.base_url, client_type="cli", device_name="Secondary")
    try:
        l2 = c2.login(email=email, password=pwd, device_name="Secondary")
        assert l2.status_code == 200
        sid2 = l2.json()["session_id"]
        rev = c1.request("DELETE", f"/api/v1/sessions/{sid2}")
        assert rev.status_code == 204
        assert c2.request("GET", "/api/v1/users/me").status_code == 401
        assert c1.request("GET", "/api/v1/users/me").status_code == 200
    finally:
        c1.close()
        c2.close()


def test_t1_f10_03_revoke_all_other_sessions(server: WadmServer) -> None:
    email = unique_email("sessall")
    pwd = "SessAll!2026"
    c1, _ = register_verify_and_login(server, email=email, password=pwd, device_name="Dev1")
    c2 = KorganClient(server.base_url, client_type="cli", device_name="Dev2")
    try:
        assert c2.login(email=email, password=pwd, device_name="Dev2").status_code == 200
        rev = c1.request("DELETE", "/api/v1/sessions")
        assert rev.status_code == 204
        assert c2.request("GET", "/api/v1/users/me").status_code == 401
        assert c1.request("GET", "/api/v1/users/me").status_code == 200
    finally:
        c1.close()
        c2.close()


def test_t1_f10_04_get_users_me(server: WadmServer) -> None:
    email = unique_email("me")
    uname = unique_username("me")
    client, _ = register_verify_and_login(server, email=email, password="UserMe!2026", username=uname)
    try:
        resp = client.request("GET", "/api/v1/users/me")
        assert resp.status_code == 200
        body = resp.json()
        assert body["email"] == email.lower()
        assert body["username"] == uname
        assert body["status"] == "active"
        assert body["mfa_enabled"] is False
    finally:
        client.close()


def test_t1_f10_05_patch_users_me_updates_username(server: WadmServer) -> None:
    client, _ = register_verify_and_login(server, email=unique_email("patchme"), password="PatchMe!2026")
    try:
        new_uname = unique_username("upd")
        p = client.request("PATCH", "/api/v1/users/me", json={"username": new_uname})
        assert p.status_code == 200
        assert p.json()["username"] == new_uname
        assert client.request("GET", "/api/v1/users/me").json()["username"] == new_uname
    finally:
        client.close()


def test_t1_f10_06_delete_users_me_schedules_deletion(server: WadmServer) -> None:
    client, _ = register_verify_and_login(server, email=unique_email("delme"), password="DeleteMe!2026")
    try:
        resp = client.request("DELETE", "/api/v1/users/me")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "pending_deletion"
        assert body["grace_days"] == 30
        assert "deletion_scheduled_at" in body
    finally:
        client.close()


def test_t1_f10_07_cancel_deletion_restores_active(server: WadmServer) -> None:
    client, _ = register_verify_and_login(server, email=unique_email("canceldel"), password="CancelDel!2026")
    try:
        assert client.request("DELETE", "/api/v1/users/me").status_code == 200
        cancel = client.request("POST", "/api/v1/users/me/deletion/cancel")
        assert cancel.status_code == 200
        assert cancel.json()["status"] == "active"
    finally:
        client.close()


def test_t1_f10_08_kvkk_export_returns_complete_bundle(server: WadmServer) -> None:
    email = unique_email("export")
    client, _ = register_verify_and_login(server, email=email, password="KvkkExport!2026")
    try:
        resp = client.request("GET", "/api/v1/users/me/export")
        assert resp.status_code == 200
        bundle = resp.json()
        for key in ("exported_at", "profile", "sessions", "passkeys", "oauth_accounts", "audit_logs", "truncated"):
            assert key in bundle, f"Missing KVKK export key {key!r}"
        assert bundle["profile"]["email"] == email.lower()
        assert len(bundle["sessions"]) >= 1
    finally:
        client.close()
