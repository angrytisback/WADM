"""Tier 3 Cross-Feature Pairwise Workflows (20 pairwise state-transition tests)."""

from __future__ import annotations

import json
import os
import time

import httpx
import pytest

from conftest import unique_email, unique_username
from lib.assertions import assert_problem_details, verify_jwt_with_jwks
from lib.client import KorganClient, WadmClient, register_verify_and_login
from lib.server import DEFAULT_PORT, WadmServer
from lib.totp import generate_totp
from lib.webauthn_cdp import VirtualAuthenticator

pytestmark = pytest.mark.tier3


def test_t3_01_register_verify_login_and_audit_chain(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    email = unique_email("t3_01")
    c, _ = register_verify_and_login(server, email=email, password="Pairwise01!2026")
    c.close()
    time.sleep(0.5)
    ver = wadm_admin.request("POST", "/api/korgan/audit/verify")
    assert ver.status_code == 200 and ver.json().get("valid") is True
    logs = wadm_admin.request("GET", "/api/korgan/audit-logs", params={"page": 1, "per_page": 50})
    assert logs.status_code == 200
    assert len(json.dumps(logs.json())) > 10


def test_t3_02_mfa_enable_revokes_other_pwd_sessions_and_requires_totp_on_relogin(
    server: WadmServer,
) -> None:
    email = unique_email("t3_02")
    pwd = "Pairwise02!2026"
    c1, _ = register_verify_and_login(server, email=email, password=pwd, device_name="Primary")
    c2 = KorganClient(server.base_url, client_type="cli", device_name="OtherPwdOnly")
    try:
        assert c2.login(email=email, password=pwd).status_code == 200
        secret = c1.request("POST", "/api/v1/mfa/setup").json()["secret"]
        en = c1.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)})
        assert en.status_code == 200
        backup_code = en.json()["backup_codes"][0]

        # Password-only session c2 must be revoked when MFA is enabled; c1 stays alive
        assert c2.request("GET", "/api/v1/users/me").status_code == 401
        assert c1.request("GET", "/api/v1/users/me").status_code == 200

        c1.logout()
        chal = c1.login(email=email, password=pwd, store_tokens=False)
        assert chal.status_code == 200 and "mfa_ticket" in chal.json()
        # TOTP anti-replay (120s lock) prevents reusing the enable code; complete MFA with an issued backup code
        fin = c1.mfa_verify(mfa_ticket=chal.json()["mfa_ticket"], code=backup_code)
        assert fin.status_code == 200
        assert c1.request("GET", "/api/v1/users/me").json()["mfa_enabled"] is True
    finally:
        c1.close()
        c2.close()


@pytest.mark.lifecycle
def test_t3_03_jwks_cryptographic_verify_across_restart(fresh_isolated_server: WadmServer) -> None:
    c, data = register_verify_and_login(
        fresh_isolated_server, email=unique_email("t3_03"), password="Pairwise03!2026"
    )
    tok = data["login"]["access_token"]
    jwks1 = httpx.get(f"{fresh_isolated_server.base_url}/.well-known/jwks.json", timeout=5.0).json()
    claims = verify_jwt_with_jwks(tok, jwks1, issuer=fresh_isolated_server.base_url, audience="korgan")
    assert claims["sub"] == data["register"]["user_id"]
    c.close()

    fresh_isolated_server.restart()
    jwks2 = httpx.get(f"{fresh_isolated_server.base_url}/.well-known/jwks.json", timeout=5.0).json()
    assert jwks1 == jwks2
    verify_jwt_with_jwks(tok, jwks2, issuer=fresh_isolated_server.base_url, audience="korgan")


def test_t3_04_web_cookie_channel_login_refresh_logout_lifecycle(server: WadmServer) -> None:
    email = unique_email("t3_04")
    pwd = "Pairwise04!2026"
    c_cli, _ = register_verify_and_login(server, email=email, password=pwd)
    c_cli.close()

    c_web = KorganClient(server.base_url, client_type="web", origin=server.base_url)
    try:
        l_resp = c_web.login(email=email, password=pwd)
        assert l_resp.status_code == 200
        assert "access_token" not in l_resp.json()
        old_acc = c_web.cookies["__Host-access_token"]

        ref_resp = c_web.refresh()
        assert ref_resp.status_code == 200
        assert c_web.cookies["__Host-access_token"] != old_acc

        assert c_web.request("GET", "/api/v1/users/me").status_code == 200
        assert c_web.logout().status_code == 204
        assert "__Host-access_token" not in c_web.cookies
        assert c_web.request("GET", "/api/v1/users/me").status_code == 401
    finally:
        c_web.close()


def test_t3_05_cli_refresh_reuse_revokes_entire_family(server: WadmServer) -> None:
    c, data = register_verify_and_login(server, email=unique_email("t3_05"), password="Pairwise05!2026")
    try:
        r0 = data["login"]["refresh_token"]
        rot = c.refresh()
        assert rot.status_code == 200
        acc1 = rot.json()["access_token"]
        ref1 = rot.json()["refresh_token"]

        # Replay r0 within the 10s rotation grace period -> 409 Conflict without revoking family
        grace_replay = c.refresh(refresh_token=r0, store_tokens=False)
        assert grace_replay.status_code == 409

        # Once outside the 10s rotation grace period, replaying r0 triggers reuse detection and revokes the family
        time.sleep(10.5)
        assert_problem_details(
            c.refresh(refresh_token=r0, store_tokens=False),
            expected_status=401,
            expected_code="AUTH_TOKEN_REUSE_DETECTED",
        )
        assert c.refresh(refresh_token=ref1, store_tokens=False).status_code == 401
        assert (
            httpx.get(
                f"{server.base_url}/api/v1/users/me",
                headers={"Authorization": f"Bearer {acc1}", "X-Client-Type": "cli"},
                timeout=5.0,
            ).status_code
            == 401
        )
    finally:
        c.close()


@pytest.mark.lifecycle
def test_t3_06_oauth_state_csrf_pairwise(server: WadmServer) -> None:
    if server.external:
        pytest.skip("OAuth config override requires self-managed mode")
    with server.swap_isolated(
        port=DEFAULT_PORT,
        extra_env={
            "KORGAN__OAUTH__GOOGLE__ENABLED": "true",
            "KORGAN__OAUTH__GOOGLE__CLIENT_ID": "t3-client",
            "KORGAN__OAUTH__GOOGLE__CLIENT_SECRET": "t3-secret",
        },
    ) as custom:
        c = KorganClient(custom.base_url, client_type="web")
        try:
            u = c.request("GET", "/api/v1/auth/oauth/google/url", use_auth=False)
            assert u.status_code == 200
            assert "__Host-oauth_state" in c.cookies
            bad_cb = c.request(
                "GET",
                "/api/v1/auth/oauth/google/callback",
                params={"code": "x", "state": "tampered_state"},
                use_auth=False,
            )
            assert_problem_details(bad_cb, expected_status=403, expected_code="AUTH_FORBIDDEN")
            assert "__Host-oauth_state" not in c.cookies
        finally:
            c.close()


@pytest.mark.browser
def test_t3_07_passkey_register_logout_login_grants_stepup(
    server: WadmServer, webauthn_page: tuple
) -> None:
    _, vauth = webauthn_page
    c, _ = register_verify_and_login(server, email=unique_email("t3_07"), password="Pairwise07!2026")
    try:
        rs = c.request("POST", "/api/v1/auth/passkeys/register/start").json()
        cred = vauth.create_credential_in_browser(rs["options"]["publicKey"])
        assert (
            c.request(
                "POST",
                "/api/v1/auth/passkeys/register/finish",
                json={"challenge_id": rs["challenge_id"], "name": "T3 Key", "credential": cred},
            ).status_code
            == 201
        )
        c.logout()

        ls = c.request("POST", "/api/v1/auth/passkeys/login/start", use_auth=False).json()
        assertion = vauth.get_assertion_in_browser(ls["options"]["publicKey"])
        fin = c.request(
            "POST",
            "/api/v1/auth/passkeys/login/finish",
            json={"challenge_id": ls["challenge_id"], "credential": assertion},
            use_auth=False,
        )
        assert fin.status_code == 200
        c.access_token = fin.json()["access_token"]
        assert c.request("GET", "/api/v1/users/me/export").status_code == 200
    finally:
        c.close()


@pytest.mark.browser
def test_t3_08_stepup_matrix_passkey_plus_mfa_downgrade(
    server: WadmServer, webauthn_page: tuple
) -> None:
    _, vauth = webauthn_page
    email = unique_email("t3_08")
    pwd = "Pairwise08!2026"
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        secret = c.request("POST", "/api/v1/mfa/setup").json()["secret"]
        assert c.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)}).status_code == 200
        # Refresh so the access JWT picks up the session's upgraded amr=["pwd", "mfa"] for StepUpUser
        assert c.refresh().status_code == 200

        rs = c.request("POST", "/api/v1/auth/passkeys/register/start").json()
        cred = vauth.create_credential_in_browser(rs["options"]["publicKey"])
        pk_id = c.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": rs["challenge_id"], "name": "Matrix Key", "credential": cred},
        ).json()["id"]

        # Log in with Passkey -> delete Passkey -> disable MFA -> fresh password login now satisfies StepUp
        ls = c.request("POST", "/api/v1/auth/passkeys/login/start", use_auth=False).json()
        assertion = vauth.get_assertion_in_browser(ls["options"]["publicKey"])
        fin = c.request(
            "POST",
            "/api/v1/auth/passkeys/login/finish",
            json={"challenge_id": ls["challenge_id"], "credential": assertion},
            use_auth=False,
        )
        assert fin.status_code == 200
        c.access_token = fin.json()["access_token"]
        assert c.request("DELETE", f"/api/v1/users/me/passkeys/{pk_id}").status_code == 204
        assert c.request("POST", "/api/v1/mfa/disable", json={"current_password": pwd}).status_code == 200
        c.logout()

        assert c.login(email=email, password=pwd).status_code == 200
        assert c.request("GET", "/api/v1/users/me/export").status_code == 200
    finally:
        c.close()


def test_t3_09_password_change_keeps_current_session_revokes_others(server: WadmServer) -> None:
    email = unique_email("t3_09")
    p1 = "Pairwise09A!2026"
    p2 = "Pairwise09B!2026"
    c1, _ = register_verify_and_login(server, email=email, password=p1, device_name="SessA")
    c2 = KorganClient(server.base_url, client_type="cli", device_name="SessB")
    try:
        assert c2.login(email=email, password=p1).status_code == 200
        assert c1.request("POST", "/api/v1/password/change", json={"current_password": p1, "new_password": p2}).status_code == 200
        assert c1.request("GET", "/api/v1/users/me").status_code == 200
        assert c2.request("GET", "/api/v1/users/me").status_code == 401
    finally:
        c1.close()
        c2.close()


def test_t3_10_password_reset_revokes_all_sessions(server: WadmServer) -> None:
    email = unique_email("t3_10")
    p1 = "Pairwise10A!2026"
    p2 = "Pairwise10B!2026"
    c1, _ = register_verify_and_login(server, email=email, password=p1, device_name="SessA")
    c2 = KorganClient(server.base_url, client_type="cli", device_name="SessB")
    try:
        assert c2.login(email=email, password=p1).status_code == 200
        assert c1.request("POST", "/api/v1/password/forgot", json={"email": email}, use_auth=False).status_code == 200
        rtok = server.wait_for_email_token(recipient=email, kind="reset")
        assert c1.request("POST", "/api/v1/password/reset", json={"token": rtok, "new_password": p2}, use_auth=False).status_code == 200
        assert c1.request("GET", "/api/v1/users/me").status_code == 401
        assert c2.request("GET", "/api/v1/users/me").status_code == 401
        assert c1.login(email=email, password=p1, store_tokens=False).status_code == 401
        assert c1.login(email=email, password=p2).status_code == 200
    finally:
        c1.close()
        c2.close()


def test_t3_11_admin_ban_unban_and_audit_chain_verification(
    server: WadmServer, wadm_admin: WadmClient, superadmin_client: KorganClient
) -> None:
    email = unique_email("t3_11")
    pwd = "Pairwise11!2026"
    victim, data = register_verify_and_login(server, email=email, password=pwd)
    uid = data["register"]["user_id"]
    try:
        assert superadmin_client.request("POST", f"/api/v1/admin/users/{uid}/ban", json={"reason": "t3 ban"}).status_code == 200
        assert victim.request("GET", "/api/v1/users/me").status_code in (401, 403)
        assert superadmin_client.request("POST", f"/api/v1/admin/users/{uid}/unban").status_code == 200
        assert victim.login(email=email, password=pwd).status_code == 200
        time.sleep(0.4)
        ver = wadm_admin.request("POST", "/api/korgan/audit/verify")
        assert ver.status_code == 200 and ver.json().get("valid") is True
    finally:
        victim.close()


def test_t3_12_multi_device_sessions_selective_and_bulk_revoke(server: WadmServer) -> None:
    email = unique_email("t3_12")
    pwd = "Pairwise12!2026"
    c_laptop, _ = register_verify_and_login(server, email=email, password=pwd, device_name="Laptop")
    c_phone = KorganClient(server.base_url, client_type="cli", device_name="Phone")
    c_cli = KorganClient(server.base_url, client_type="cli", device_name="CLI")
    try:
        sid_phone = c_phone.login(email=email, password=pwd, device_name="Phone").json()["session_id"]
        assert c_cli.login(email=email, password=pwd, device_name="CLI").status_code == 200
        sess = c_laptop.request("GET", "/api/v1/sessions").json()
        assert len(sess) == 3
        assert sum(1 for s in sess if s["is_current"]) == 1

        assert c_laptop.request("DELETE", f"/api/v1/sessions/{sid_phone}").status_code == 204
        assert c_phone.request("GET", "/api/v1/users/me").status_code == 401
        assert c_cli.request("GET", "/api/v1/users/me").status_code == 200

        assert c_laptop.request("DELETE", "/api/v1/sessions").status_code == 204
        assert c_cli.request("GET", "/api/v1/users/me").status_code == 401
        assert c_laptop.request("GET", "/api/v1/users/me").status_code == 200
    finally:
        c_laptop.close()
        c_phone.close()
        c_cli.close()


def test_t3_13_profile_update_reflected_in_admin_and_audit(
    server: WadmServer, wadm_admin: WadmClient, superadmin_client: KorganClient
) -> None:
    email = unique_email("t3_13")
    c, data = register_verify_and_login(server, email=email, password="Pairwise13!2026")
    uid = data["register"]["user_id"]
    new_u = unique_username("t3p")
    try:
        assert c.request("PATCH", "/api/v1/users/me", json={"username": new_u}).status_code == 200
        assert c.request("GET", "/api/v1/users/me").json()["username"] == new_u
        adm = superadmin_client.request("GET", "/api/v1/admin/users", params={"page": 1, "per_page": 100}).json()
        matched = [u for u in adm["items"] if u["id"] == uid]
        assert matched and matched[0]["username"] == new_u
        time.sleep(0.3)
        assert wadm_admin.request("POST", "/api/korgan/audit/verify").json()["valid"] is True
    finally:
        c.close()


@pytest.mark.browser
def test_t3_14_kvkk_export_completeness_and_zero_secret_leakage(
    server: WadmServer, webauthn_page: tuple
) -> None:
    _, vauth = webauthn_page
    pwd = "Pairwise14!SecretPwd!"
    c, _ = register_verify_and_login(
        server, email=unique_email("t3_14"), password=pwd, username=unique_username("kvkk")
    )
    try:
        secret = c.request("POST", "/api/v1/mfa/setup").json()["secret"]
        assert c.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)}).status_code == 200
        # Refresh so the access JWT picks up the session's upgraded amr=["pwd", "mfa"] for StepUpUser
        assert c.refresh().status_code == 200
        rs = c.request("POST", "/api/v1/auth/passkeys/register/start").json()
        cred = vauth.create_credential_in_browser(rs["options"]["publicKey"])
        assert (
            c.request(
                "POST",
                "/api/v1/auth/passkeys/register/finish",
                json={"challenge_id": rs["challenge_id"], "name": "KVKK Key", "credential": cred},
            ).status_code
            == 201
        )
        exp = c.request("GET", "/api/v1/users/me/export")
        assert exp.status_code == 200
        bundle = exp.json()
        assert len(bundle["passkeys"]) == 1
        assert len(bundle["sessions"]) >= 1
        raw_json = json.dumps(bundle)
        assert pwd not in raw_json
        assert secret not in raw_json
        assert "password_hash" not in raw_json
    finally:
        c.close()


def test_t3_15_account_deletion_grace_period_and_cancel_restoration(server: WadmServer) -> None:
    email = unique_email("t3_15")
    pwd = "Pairwise15!2026"
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        d = c.request("DELETE", "/api/v1/users/me")
        assert d.status_code == 200 and d.json()["status"] == "pending_deletion"
        assert c.request("GET", "/api/v1/users/me").status_code == 403
        assert c.login(email=email, password=pwd, store_tokens=False).status_code == 403
        assert c.request("POST", "/api/v1/users/me/deletion/cancel").status_code == 200
        assert c.request("GET", "/api/v1/users/me").json()["status"] == "active"
    finally:
        c.close()


def test_t3_16_ws_ticket_invalidated_on_session_logout_and_single_use(server: WadmServer) -> None:
    c, _ = register_verify_and_login(server, email=unique_email("t3_16"), password="Pairwise16!2026")
    gw_secret = os.environ.get("KORGAN__AUTH__WS_GATEWAY_SECRET", "e2e-gateway-secret-0123456789abcdef")
    try:
        t1 = c.request("POST", "/api/v1/auth/ws-ticket").json()["ticket"]
        v1 = c.request(
            "POST",
            "/api/v1/auth/ws-ticket/verify",
            json={"ticket": t1},
            headers={"X-Gateway-Secret": gw_secret},
            use_auth=False,
        )
        assert v1.status_code == 200
        # Replay t1 -> 401
        assert (
            c.request(
                "POST",
                "/api/v1/auth/ws-ticket/verify",
                json={"ticket": t1},
                headers={"X-Gateway-Secret": gw_secret},
                use_auth=False,
            ).status_code
            == 401
        )

        # Issue t2 then logout before verify -> 401
        t2 = c.request("POST", "/api/v1/auth/ws-ticket").json()["ticket"]
        assert c.logout().status_code == 204
        assert (
            c.request(
                "POST",
                "/api/v1/auth/ws-ticket/verify",
                json={"ticket": t2},
                headers={"X-Gateway-Secret": gw_secret},
                use_auth=False,
            ).status_code
            == 401
        )
    finally:
        c.close()


@pytest.mark.lifecycle
def test_t3_17_readiness_and_status_agreement_across_restart(
    fresh_isolated_server: WadmServer,
) -> None:
    wadm = WadmClient(fresh_isolated_server.base_url)
    try:
        wadm.ensure_admin_session()
        for _ in range(2):
            assert httpx.get(f"{fresh_isolated_server.base_url}/health/ready", timeout=5.0).status_code == 200
            assert httpx.get(f"{fresh_isolated_server.base_url}/api/health", timeout=5.0).status_code == 200
            assert wadm.request("GET", "/api/korgan/status").status_code == 200
            assert len(httpx.get(f"{fresh_isolated_server.base_url}/.well-known/jwks.json", timeout=5.0).json()["keys"]) >= 1
            fresh_isolated_server.restart()
    finally:
        wadm.close()


def test_t3_18_lockout_admin_unlock_login_audit_verify(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    email = unique_email("t3_18")
    pwd = "Pairwise18!2026"
    c, data = register_verify_and_login(server, email=email, password=pwd)
    uid = data["register"]["user_id"]
    c.logout()
    try:
        for _ in range(5):
            c.login(email=email, password="BadPassword!99", store_tokens=False)
        assert c.login(email=email, password=pwd, store_tokens=False).status_code in (401, 403)
        assert wadm_admin.request("POST", f"/api/korgan/users/{uid}/unlock").status_code == 200
        assert c.login(email=email, password=pwd).status_code == 200
        time.sleep(0.3)
        assert wadm_admin.request("POST", "/api/korgan/audit/verify").json()["valid"] is True
    finally:
        c.close()


def test_t3_19_wadm_native_and_korgan_coexistence(
    wadm_admin: WadmClient, superadmin_client: KorganClient
) -> None:
    assert wadm_admin.request("GET", "/api/stats").status_code == 200
    assert wadm_admin.request("GET", "/api/korgan/status").status_code == 200
    assert superadmin_client.request("GET", "/api/v1/admin/users").status_code == 200


@pytest.mark.browser
def test_t3_20_browser_cors_spa_and_authcontext_isolation(
    server: WadmServer, wadm_admin: WadmClient, page
) -> None:
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    assert wadm_admin.token is not None
    page.context.add_cookies(
        [
            {
                "name": "wadm_token",
                "value": wadm_admin.token,
                "url": server.localhost_url,
                "httpOnly": True,
                "sameSite": "Strict",
            }
        ]
    )
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    k_status = page.evaluate("async () => (await fetch('/api/v1/users/me', { headers: { 'X-Client-Type': 'web' } })).status")
    assert k_status == 401
    w_status = page.evaluate("async () => (await fetch('/api/stats')).status")
    assert w_status == 200
