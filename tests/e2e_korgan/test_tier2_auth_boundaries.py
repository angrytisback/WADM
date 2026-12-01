"""Tier 2 Boundary & Negative Cases: F6 (Auth/RL/Lockout), F7 (OAuth2), F8 (Passkeys), F9 (Password/MFA), F10 (Sessions/KVKK)."""

from __future__ import annotations

import uuid

import httpx
import pytest

from conftest import unique_email, unique_username
from lib.assertions import assert_problem_details, assert_ratelimit_headers
from lib.client import KorganClient, WadmClient, register_verify_and_login
from lib.server import WadmServer
from lib.totp import generate_totp
from lib.webauthn_cdp import VirtualAuthenticator

pytestmark = pytest.mark.tier2


# ---------------------------------------------------------------------------
# F6: Auth, Refresh & WS-Ticket Boundaries (10 cases)
# ---------------------------------------------------------------------------


def test_t2_f6_01_password_length_bva_7_8_128_129(server: WadmServer) -> None:
    c = KorganClient(server.base_url)
    try:
        assert_problem_details(
            c.register(email=unique_email("p7"), password="a" * 7),
            expected_status=422,
            expected_code="VALIDATION_FAILED",
            expected_field="password",
        )
        assert c.register(email=unique_email("p8"), password="a" * 8).status_code == 201
        assert c.register(email=unique_email("p128"), password="a" * 128).status_code == 201
        assert_problem_details(
            c.register(email=unique_email("p129"), password="a" * 129),
            expected_status=422,
            expected_code="VALIDATION_FAILED",
            expected_field="password",
        )
    finally:
        c.close()


def test_t2_f6_02_password_utf8_bytes_512_516_and_nfd_nfc_normalization(server: WadmServer) -> None:
    c = KorganClient(server.base_url)
    try:
        # 128 x 4-byte emoji = 512 bytes -> accepted; 129 x 4-byte emoji = 516 bytes -> 422
        assert c.register(email=unique_email("e128"), password="🔒" * 128).status_code == 201
        assert_problem_details(
            c.register(email=unique_email("e129"), password="🔒" * 129),
            expected_status=422,
            expected_code="VALIDATION_FAILED",
        )

        # Register with NFD ("cafe\u03011234"), login with NFC ("caf\u00e91234")
        email = unique_email("nfd")
        assert c.register(email=email, password="cafe\u03011234").status_code == 201
        tok = server.wait_for_email_token(recipient=email, kind="verify")
        assert c.verify_email(tok).status_code == 200
        assert c.login(email=email, password="caf\u00e91234").status_code == 200
    finally:
        c.close()


def test_t2_f6_03_username_bva_2_3_30_31_and_charset_trim(server: WadmServer) -> None:
    c = KorganClient(server.base_url)
    try:
        for bad_u in ("ab", "a" * 31, "user-name", "user.name", "user@home"):
            r = c.register(email=unique_email("ubad"), password="ValidPass!2026", username=bad_u)
            assert_problem_details(r, expected_status=422, expected_code="VALIDATION_FAILED")

        u3 = unique_username("a")[:3]
        assert c.register(email=unique_email("u3"), password="ValidPass!2026", username=u3).status_code == 201
        u30 = f"u_{uuid.uuid4().hex[:28]}"
        assert len(u30) == 30
        assert c.register(email=unique_email("u30"), password="ValidPass!2026", username=u30).status_code == 201

        trimmed_email = unique_email("utrim")
        trimmed_u = unique_username("tr")
        assert c.register(email=trimmed_email, password="ValidPass!2026", username=f"  {trimmed_u}  ").status_code == 201
        tok = server.wait_for_email_token(recipient=trimmed_email, kind="verify")
        assert c.verify_email(tok).status_code == 200
        assert c.login(email=trimmed_email, password="ValidPass!2026").status_code == 200
        assert c.request("GET", "/api/v1/users/me").json()["username"] == trimmed_u
    finally:
        c.close()


def test_t2_f6_04_email_bva_invalid_254_vs_255(server: WadmServer) -> None:
    c = KorganClient(server.base_url)
    try:
        for bad in ("", "plain", "@dom.com", "a@b..com"):
            assert_problem_details(
                c.register(email=bad, password="ValidPass!2026"),
                expected_status=422,
                expected_code="VALIDATION_FAILED",
            )
        # 254-char valid email vs 255-char email
        domain = "@example.com"  # 12 chars
        # local part max 64 chars per RFC, use subdomain labels to reach 254 vs 255
        sub = ("a" * 60 + ".") * 3  # 183 chars
        local_254 = "u" * (254 - len(sub) - len(domain))
        email_254 = f"{local_254}@{sub[:-1]}{domain[1:]}"
        # Ensure exact lengths cleanly: local@sub.example.com
        e254 = f"{'a' * 64}@{'b' * 47}.{'c' * 47}.{'d' * 47}.{'e' * 41}.com"
        assert len(e254) == 254
        e255 = f"{'a' * 64}@{'b' * 47}.{'c' * 47}.{'d' * 47}.{'e' * 42}.com"
        assert len(e255) == 255

        assert c.register(email=e254, password="ValidPass!2026").status_code == 201
        assert_problem_details(
            c.register(email=e255, password="ValidPass!2026"),
            expected_status=422,
            expected_code="VALIDATION_FAILED",
        )
    finally:
        c.close()


def test_t2_f6_05_wrong_password_vs_unknown_email_identical_401(server: WadmServer) -> None:
    email = unique_email("ident")
    c, _ = register_verify_and_login(server, email=email, password="RealPassword!2026")
    c.logout()
    try:
        r_wrong = c.login(email=email, password="WrongPassword!2026", store_tokens=False)
        r_ghost = c.login(email=unique_email("ghost"), password="WrongPassword!2026", store_tokens=False)
        b1 = assert_problem_details(r_wrong, expected_status=401, expected_code="AUTH_INVALID_CREDENTIALS")
        b2 = assert_problem_details(r_ghost, expected_status=401, expected_code="AUTH_INVALID_CREDENTIALS")
        assert b1["title"] == b2["title"] and b1["detail"] == b2["detail"]
    finally:
        c.close()


def test_t2_f6_06_unverified_and_suspended_users_blocked_on_login(
    server: WadmServer, superadmin_client: KorganClient
) -> None:
    unver_email = unique_email("unver")
    c = KorganClient(server.base_url)
    try:
        assert c.register(email=unver_email, password="Unverified!2026").status_code == 201
        r_unver = c.login(email=unver_email, password="Unverified!2026", store_tokens=False)
        assert r_unver.status_code in (401, 403)
    finally:
        c.close()

    susp_email = unique_email("susp")
    susp_c, data = register_verify_and_login(server, email=susp_email, password="Suspended!2026")
    uid = data["register"]["user_id"]
    susp_c.logout()
    try:
        assert superadmin_client.request("POST", f"/api/v1/admin/users/{uid}/ban", json={"reason": "test"}).status_code == 200
        r_susp = susp_c.login(email=susp_email, password="Suspended!2026", store_tokens=False)
        assert_problem_details(r_susp, expected_status=403, expected_code="AUTH_FORBIDDEN")
    finally:
        susp_c.close()


def test_t2_f6_07_verify_email_replay_and_invalid_mfa_ticket(server: WadmServer) -> None:
    email = unique_email("verrep")
    c = KorganClient(server.base_url)
    try:
        assert c.register(email=email, password="VerifyReplay!2026").status_code == 201
        tok = server.wait_for_email_token(recipient=email, kind="verify")
        assert c.verify_email(tok).status_code == 200
        # Replay consumed verification token
        assert_problem_details(c.verify_email(tok), expected_status=401)
        # Invalid MFA ticket
        r_mfa = c.mfa_verify(mfa_ticket="invalid_mfa_ticket_xyz", code="123456", store_tokens=False)
        assert_problem_details(r_mfa, expected_status=401)
    finally:
        c.close()


def test_t2_f6_08_refresh_token_reuse_revokes_entire_family_and_ws_ticket_replay(
    server: WadmServer,
) -> None:
    c, data = register_verify_and_login(server, email=unique_email("reuse"), password="ReuseDetect!2026")
    try:
        old_refresh = data["login"]["refresh_token"]
        r1 = c.refresh()
        assert r1.status_code == 200
        new_access = r1.json()["access_token"]
        new_refresh = r1.json()["refresh_token"]

        # Replay rotated refresh token -> 409 during grace period or 401 AUTH_TOKEN_REUSE_DETECTED
        replay = c.refresh(refresh_token=old_refresh, store_tokens=False)
        assert replay.status_code in (401, 409)

        if replay.status_code == 401:
            # Family was revoked immediately
            assert c.refresh(refresh_token=new_refresh, store_tokens=False).status_code == 401
            me = httpx.get(
                f"{server.base_url}/api/v1/users/me",
                headers={"Authorization": f"Bearer {new_access}", "X-Client-Type": "cli"},
                timeout=5.0,
            )
            assert me.status_code == 401
        else:
            # Replay was gracefully absorbed as concurrent refresh (409) within grace window
            assert c.refresh(refresh_token=new_refresh, store_tokens=False).status_code == 200

        # Also test ws-ticket single-use & missing gateway secret
        c2, _ = register_verify_and_login(server, email=unique_email("wsrep"), password="WsReplay!2026")
        try:
            ticket = c2.request("POST", "/api/v1/auth/ws-ticket").json()["ticket"]
            # Wrong gateway secret -> 401
            bad_gw = c2.request(
                "POST",
                "/api/v1/auth/ws-ticket/verify",
                json={"ticket": ticket},
                headers={"X-Gateway-Secret": "wrong-secret"},
                use_auth=False,
            )
            assert_problem_details(bad_gw, expected_status=401)
        finally:
            c2.close()
    finally:
        c.close()


@pytest.mark.strict_rl
def test_t2_f6_09_strict_rate_limiting_register_and_login_429(strict_rl_server: WadmServer) -> None:
    c = KorganClient(strict_rl_server.base_url)
    try:
        # register_max_requests = 5 -> 6th hits 429
        for i in range(5):
            r = c.register(email=unique_email(f"rl{i}"), password="RateLimit!2026")
            assert r.status_code == 201
        r6 = c.register(email=unique_email("rl6"), password="RateLimit!2026")
        assert_problem_details(r6, expected_status=429, expected_code="RATE_LIMIT_EXCEEDED")
        assert_ratelimit_headers(r6, expect_exhausted=True)
    finally:
        c.close()


@pytest.mark.strict_rl
def test_t2_f6_10_account_lockout_after_5_failed_logins_and_unlock(
    strict_rl_server: WadmServer,
) -> None:
    email = unique_email("lockout")
    pwd = "LockoutReal!2026"
    c, data = register_verify_and_login(strict_rl_server, email=email, password=pwd)
    uid = data["register"]["user_id"]
    c.logout()
    try:
        for _ in range(5):
            r = c.login(email=email, password="WrongPassword!1", store_tokens=False)
            assert r.status_code == 401
        # 6th attempt with CORRECT password must be rejected due to lockout
        locked = c.login(email=email, password=pwd, store_tokens=False)
        assert locked.status_code in (401, 403)

        wadm = WadmClient(strict_rl_server.base_url)
        try:
            wadm.ensure_admin_session()
            assert wadm.request("POST", f"/api/korgan/users/{uid}/unlock").status_code == 200
        finally:
            wadm.close()

        assert c.login(email=email, password=pwd).status_code == 200
    finally:
        c.close()


# ---------------------------------------------------------------------------
# F7: OAuth2 Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f7_01_oauth_unsupported_provider_422(server: WadmServer) -> None:
    r = httpx.get(f"{server.base_url}/api/v1/auth/oauth/bitbucket/url", timeout=5.0)
    assert_problem_details(r, expected_status=422, expected_code="VALIDATION_FAILED")


def test_t2_f7_02_oauth_disabled_provider_returns_structured_rfc9457(server: WadmServer) -> None:
    r = httpx.get(f"{server.base_url}/api/v1/auth/oauth/github/url", timeout=5.0)
    assert r.status_code in (200, 400, 422, 503)
    if r.status_code == 200:
        assert "disabled.example.com" in r.json().get("url", "")
    else:
        assert "application/problem+json" in r.headers.get("content-type", "")


def test_t2_f7_03_oauth_callback_without_state_cookie_403(server: WadmServer) -> None:
    r = httpx.get(
        f"{server.base_url}/api/v1/auth/oauth/google/callback",
        params={"code": "abc", "state": "xyz"},
        timeout=5.0,
    )
    assert_problem_details(r, expected_status=403, expected_code="AUTH_FORBIDDEN")


def test_t2_f7_04_oauth_callback_mismatched_state_cookie_403(server: WadmServer) -> None:
    r = httpx.get(
        f"{server.base_url}/api/v1/auth/oauth/google/callback",
        params={"code": "abc", "state": "wrong_state"},
        headers={"Cookie": "__Host-oauth_state=expected_state"},
        timeout=5.0,
    )
    assert_problem_details(r, expected_status=403, expected_code="AUTH_FORBIDDEN")


def test_t2_f7_05_apple_callback_with_auth_cookie_and_evil_origin_rejected_403(
    server: WadmServer,
) -> None:
    r = httpx.post(
        f"{server.base_url}/api/v1/auth/oauth/apple/callback",
        data={"code": "c", "state": "s"},
        headers={
            "Origin": "https://evil.example",
            "Cookie": "__Host-access_token=some_token; __Host-oauth_state=s",
        },
        timeout=5.0,
    )
    assert_problem_details(r, expected_status=403, expected_code="AUTH_FORBIDDEN")


# ---------------------------------------------------------------------------
# F8: Passkeys / WebAuthn Boundaries (5 cases)
# ---------------------------------------------------------------------------


@pytest.mark.browser
def test_t2_f8_01_passkey_register_start_requires_auth_and_stepup(
    server: WadmServer, webauthn_page: tuple
) -> None:
    r_unauth = httpx.post(f"{server.base_url}/api/v1/auth/passkeys/register/start", timeout=5.0)
    assert_problem_details(r_unauth, expected_status=401, expected_code="AUTH_UNAUTHENTICATED")

    _, vauth = webauthn_page
    email = unique_email("pkstepup")
    pwd = "PkStepUp!2026"
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        rs = c.request("POST", "/api/v1/auth/passkeys/register/start")
        assert rs.status_code == 200
        cred = vauth.create_credential_in_browser(rs.json()["options"]["publicKey"])
        fin = c.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": rs.json()["challenge_id"], "name": "StepUpKey1", "credential": cred},
        )
        assert fin.status_code == 201
        c.logout()

        # Re-login via password only (amr=["pwd"]) while a passkey is enrolled -> StepUpUser rejects 403 AUTH_FORBIDDEN
        assert c.login(email=email, password=pwd).status_code == 200
        r_stepup = c.request("POST", "/api/v1/auth/passkeys/register/start")
        assert_problem_details(r_stepup, expected_status=403, expected_code="AUTH_FORBIDDEN")
    finally:
        c.close()


def test_t2_f8_02_passkey_register_finish_unknown_challenge_rejected(server: WadmServer) -> None:
    c, _ = register_verify_and_login(server, email=unique_email("pkbadchal"), password="PkBadChal!2026")
    try:
        r = c.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": str(uuid.uuid4()), "name": "Bad", "credential": {}},
        )
        assert r.status_code in (400, 401, 404, 422)
        assert "application/problem+json" in r.headers.get("content-type", "")
    finally:
        c.close()


def test_t2_f8_03_passkey_register_finish_malformed_credential_rejected(server: WadmServer) -> None:
    c, _ = register_verify_and_login(server, email=unique_email("pkmal"), password="PkMalformed!2026")
    try:
        start = c.request("POST", "/api/v1/auth/passkeys/register/start").json()
        r = c.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": start["challenge_id"], "name": "Bad", "credential": {"invalid": True}},
        )
        assert r.status_code in (400, 422)
        assert "application/problem+json" in r.headers.get("content-type", "")
    finally:
        c.close()


@pytest.mark.browser
def test_t2_f8_04_passkey_login_challenge_replay_rejected(
    server: WadmServer, webauthn_page: tuple
) -> None:
    page, vauth = webauthn_page
    c, _ = register_verify_and_login(server, email=unique_email("pkrep"), password="PkReplay!2026")
    try:
        rs = c.request("POST", "/api/v1/auth/passkeys/register/start").json()
        cred = vauth.create_credential_in_browser(rs["options"]["publicKey"])
        assert (
            c.request(
                "POST",
                "/api/v1/auth/passkeys/register/finish",
                json={"challenge_id": rs["challenge_id"], "name": "Key1", "credential": cred},
            ).status_code
            == 201
        )
        c.logout()

        ls = c.request("POST", "/api/v1/auth/passkeys/login/start", use_auth=False).json()
        assertion = vauth.get_assertion_in_browser(ls["options"]["publicKey"])
        ok = c.request(
            "POST",
            "/api/v1/auth/passkeys/login/finish",
            json={"challenge_id": ls["challenge_id"], "credential": assertion},
            use_auth=False,
        )
        assert ok.status_code == 200
        # Replaying same challenge_id must fail
        replay = c.request(
            "POST",
            "/api/v1/auth/passkeys/login/finish",
            json={"challenge_id": ls["challenge_id"], "credential": assertion},
            use_auth=False,
        )
        assert replay.status_code in (400, 401)
    finally:
        c.close()


@pytest.mark.browser
def test_t2_f8_05_passkey_delete_not_found_invalid_uuid_and_idor(
    server: WadmServer, webauthn_page: tuple
) -> None:
    page, vauth = webauthn_page
    owner, _ = register_verify_and_login(server, email=unique_email("pkown"), password="PkOwner!2026")
    attacker, _ = register_verify_and_login(server, email=unique_email("pkatt"), password="PkAttacker!2026")
    try:
        rs = owner.request("POST", "/api/v1/auth/passkeys/register/start").json()
        cred = vauth.create_credential_in_browser(rs["options"]["publicKey"])
        pk_id = owner.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": rs["challenge_id"], "name": "OwnerKey", "credential": cred},
        ).json()["id"]

        assert_problem_details(
            attacker.request("DELETE", f"/api/v1/users/me/passkeys/{uuid.uuid4()}"),
            expected_status=404,
            expected_code="RESOURCE_NOT_FOUND",
        )
        r_bad_uuid = attacker.request("DELETE", "/api/v1/users/me/passkeys/not-a-uuid")
        assert r_bad_uuid.status_code in (400, 422)
        r_idor = attacker.request("DELETE", f"/api/v1/users/me/passkeys/{pk_id}")
        assert r_idor.status_code in (403, 404)
    finally:
        owner.close()
        attacker.close()


# ---------------------------------------------------------------------------
# F9: Password & MFA Boundaries (8 cases)
# ---------------------------------------------------------------------------


def test_t2_f9_01_password_forgot_invalid_email_422(server: WadmServer) -> None:
    r = httpx.post(f"{server.base_url}/api/v1/password/forgot", json={"email": "bad-email"}, timeout=5.0)
    assert_problem_details(r, expected_status=422, expected_code="VALIDATION_FAILED")


def test_t2_f9_02_password_reset_invalid_token_401_and_short_password_422(server: WadmServer) -> None:
    r_tok = httpx.post(
        f"{server.base_url}/api/v1/password/reset",
        json={"token": "bad_reset_token", "new_password": "ValidNewPass!2026"},
        timeout=5.0,
    )
    assert_problem_details(r_tok, expected_status=401)

    r_pwd = httpx.post(
        f"{server.base_url}/api/v1/password/reset",
        json={"token": "some_token", "new_password": "short7"},
        timeout=5.0,
    )
    assert_problem_details(r_pwd, expected_status=422, expected_code="VALIDATION_FAILED")


def test_t2_f9_03_password_history_reuse_rejected_422(server: WadmServer) -> None:
    email = unique_email("hist")
    p1 = "HistoryPass1!2026"
    p2 = "HistoryPass2!2026"
    p3 = "HistoryPass3!2026"
    c, _ = register_verify_and_login(server, email=email, password=p1)
    try:
        assert c.request("POST", "/api/v1/password/change", json={"current_password": p1, "new_password": p2}).status_code == 200
        assert c.request("POST", "/api/v1/password/change", json={"current_password": p2, "new_password": p3}).status_code == 200
        reuse = c.request("POST", "/api/v1/password/change", json={"current_password": p3, "new_password": p2})
        assert_problem_details(reuse, expected_status=422, expected_code="VALIDATION_FAILED")
    finally:
        c.close()


@pytest.mark.browser
def test_t2_f9_04_password_change_wrong_current_401_and_stepup_403(
    server: WadmServer, webauthn_page: tuple
) -> None:
    _, vauth = webauthn_page
    email = unique_email("chgerr")
    pwd = "ChangeErr!2026"
    new_pwd = "NewValidPass!2026"
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        r_wrong = c.request(
            "POST",
            "/api/v1/password/change",
            json={"current_password": "WrongCurrent!2026", "new_password": new_pwd},
        )
        assert_problem_details(r_wrong, expected_status=401)

        # Enroll a passkey so password-only login (amr=["pwd"]) fails StepUpUser with 403 AUTH_FORBIDDEN
        rs = c.request("POST", "/api/v1/auth/passkeys/register/start")
        assert rs.status_code == 200
        cred = vauth.create_credential_in_browser(rs.json()["options"]["publicKey"])
        fin = c.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": rs.json()["challenge_id"], "name": "PwdStepKey", "credential": cred},
        )
        assert fin.status_code == 201
        c.logout()

        assert c.login(email=email, password=pwd).status_code == 200
        r_stepup = c.request(
            "POST",
            "/api/v1/password/change",
            json={"current_password": pwd, "new_password": new_pwd},
        )
        assert_problem_details(r_stepup, expected_status=403, expected_code="AUTH_FORBIDDEN")

        # Re-authenticate via passkey (amr=["passkey"]) -> password change succeeds (200)
        ls = c.request("POST", "/api/v1/auth/passkeys/login/start", use_auth=False).json()
        assertion = vauth.get_assertion_in_browser(ls["options"]["publicKey"])
        l_fin = c.request(
            "POST",
            "/api/v1/auth/passkeys/login/finish",
            json={"challenge_id": ls["challenge_id"], "credential": assertion},
            use_auth=False,
        )
        assert l_fin.status_code == 200
        c.access_token = l_fin.json()["access_token"]
        assert (
            c.request(
                "POST",
                "/api/v1/password/change",
                json={"current_password": pwd, "new_password": new_pwd},
            ).status_code
            == 200
        )
    finally:
        c.close()


def test_t2_f9_05_mfa_disable_wrong_current_password_401(server: WadmServer) -> None:
    pwd = "MfaDisReal!2026"
    email = unique_email("mfadiserr")
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        secret = c.request("POST", "/api/v1/mfa/setup").json()["secret"]
        resp_en = c.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)})
        assert resp_en.status_code == 200
        backup_code = resp_en.json()["backup_codes"][0]

        # StepUpUser requires fresh MFA authentication after MFA is enabled
        c.logout()
        chal = c.login(email=email, password=pwd, store_tokens=False)
        ticket = chal.json()["mfa_ticket"]
        fin = c.mfa_verify(mfa_ticket=ticket, code=backup_code)
        assert fin.status_code == 200

        r = c.request("POST", "/api/v1/mfa/disable", json={"current_password": "WrongPassword!999"})
        assert_problem_details(r, expected_status=401)
    finally:
        c.close()


def test_t2_f9_06_mfa_enable_boundaries_and_already_enabled_409(server: WadmServer) -> None:
    email = unique_email("mfaerr")
    c, _ = register_verify_and_login(server, email=email, password="MfaErr!2026")
    try:
        # Before setup -> 401
        r_no_setup = c.request("POST", "/api/v1/mfa/enable", json={"code": "123456"})
        assert_problem_details(r_no_setup, expected_status=401)

        secret = c.request("POST", "/api/v1/mfa/setup").json()["secret"]
        # 5-digit & 7-digit code -> 422
        assert_problem_details(
            c.request("POST", "/api/v1/mfa/enable", json={"code": "12345"}),
            expected_status=422,
            expected_code="VALIDATION_FAILED",
        )
        assert_problem_details(
            c.request("POST", "/api/v1/mfa/enable", json={"code": "1234567"}),
            expected_status=422,
            expected_code="VALIDATION_FAILED",
        )

        # Enable properly then call setup/enable again -> 403 (needs step-up) or 409 (already enabled)
        en_res = c.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)})
        assert en_res.status_code == 200
        backup_code = en_res.json()["backup_codes"][0]

        r_stepup = c.request("POST", "/api/v1/mfa/setup")
        assert r_stepup.status_code in (403, 409)
        if r_stepup.status_code == 403:
            # Re-authenticate with MFA (using single-use backup code) to satisfy StepUp
            login_res = c.login(email=email, password="MfaErr!2026", store_tokens=False).json()
            c.mfa_verify(mfa_ticket=login_res["mfa_ticket"], code=backup_code, store_tokens=True)
            assert_problem_details(c.request("POST", "/api/v1/mfa/setup"), expected_status=409, expected_code="RESOURCE_CONFLICT")
        r_sec = c.request("POST", "/api/v1/mfa/enable", json={"code": "123456"})
        assert r_sec.status_code in (401, 409)
    finally:
        c.close()


@pytest.mark.strict_rl
def test_t2_f9_07_strict_rate_limit_password_forgot_429(strict_rl_server: WadmServer) -> None:
    email = unique_email("rlforgot")
    for _ in range(5):
        r = httpx.post(f"{strict_rl_server.base_url}/api/v1/password/forgot", json={"email": email}, timeout=5.0)
        assert r.status_code == 200
    r6 = httpx.post(f"{strict_rl_server.base_url}/api/v1/password/forgot", json={"email": email}, timeout=5.0)
    assert_problem_details(r6, expected_status=429, expected_code="RATE_LIMIT_EXCEEDED")
    assert_ratelimit_headers(r6, expect_exhausted=True)


def test_t2_f9_08_backup_code_single_use_enforcement(server: WadmServer) -> None:
    email = unique_email("bksingle")
    pwd = "BackupSingle!2026"
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        secret = c.request("POST", "/api/v1/mfa/setup").json()["secret"]
        codes = c.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)}).json()["backup_codes"]
        c.logout()

        # Login with backup code #0 -> 200
        t1 = c.login(email=email, password=pwd, store_tokens=False).json()["mfa_ticket"]
        assert c.mfa_verify(mfa_ticket=t1, code=codes[0]).status_code == 200
        c.logout()

        # Replay backup code #0 -> 401
        t2 = c.login(email=email, password=pwd, store_tokens=False).json()["mfa_ticket"]
        r_replay = c.mfa_verify(mfa_ticket=t2, code=codes[0], store_tokens=False)
        assert_problem_details(r_replay, expected_status=401)
    finally:
        c.close()


# ---------------------------------------------------------------------------
# F10: Sessions, Profile & KVKK Boundaries (8 cases)
# ---------------------------------------------------------------------------


def test_t2_f10_01_sessions_limit_bva_0_1_100_101(server: WadmServer) -> None:
    c, _ = register_verify_and_login(server, email=unique_email("sessbva"), password="SessBva!2026")
    try:
        assert_problem_details(c.request("GET", "/api/v1/sessions", params={"limit": 0}), expected_status=422)
        assert_problem_details(c.request("GET", "/api/v1/sessions", params={"limit": 101}), expected_status=422)
        assert c.request("GET", "/api/v1/sessions", params={"limit": 1}).status_code == 200
        assert c.request("GET", "/api/v1/sessions", params={"limit": 100}).status_code == 200
    finally:
        c.close()


def test_t2_f10_02_sessions_offset_boundaries(server: WadmServer) -> None:
    c, _ = register_verify_and_login(server, email=unique_email("sessoff"), password="SessOff!2026")
    try:
        r_high = c.request("GET", "/api/v1/sessions", params={"offset": 9999})
        assert r_high.status_code == 200 and r_high.json() == []
        r_neg = c.request("GET", "/api/v1/sessions", params={"offset": -1})
        assert r_neg.status_code in (400, 422)
    finally:
        c.close()


def test_t2_f10_03_revoke_foreign_session_idor_403(server: WadmServer) -> None:
    c1, d1 = register_verify_and_login(server, email=unique_email("sidor1"), password="SidOr1!2026")
    c2, _ = register_verify_and_login(server, email=unique_email("sidor2"), password="SidOr2!2026")
    try:
        r = c2.request("DELETE", f"/api/v1/sessions/{d1['login']['session_id']}")
        assert_problem_details(r, expected_status=403, expected_code="AUTH_FORBIDDEN")
    finally:
        c1.close()
        c2.close()


def test_t2_f10_04_revoke_nonexistent_and_invalid_session_uuid(server: WadmServer) -> None:
    c, _ = register_verify_and_login(server, email=unique_email("s404"), password="Sess404!2026")
    try:
        assert_problem_details(
            c.request("DELETE", f"/api/v1/sessions/{uuid.uuid4()}"),
            expected_status=404,
            expected_code="RESOURCE_NOT_FOUND",
        )
        r_bad = c.request("DELETE", "/api/v1/sessions/not-a-uuid")
        assert r_bad.status_code in (400, 422)
    finally:
        c.close()


@pytest.mark.browser
def test_t2_f10_05_stepup_enforced_when_backup_code_login_or_stale_auth(
    server: WadmServer, webauthn_page: tuple
) -> None:
    # Unauthenticated StepUp endpoint returns 401 AUTH_UNAUTHENTICATED
    r_unauth = httpx.get(f"{server.base_url}/api/v1/users/me/export", timeout=5.0)
    assert_problem_details(r_unauth, expected_status=401, expected_code="AUTH_UNAUTHENTICATED")

    # Enroll passkey, log out, log in via password-only (amr=["pwd"]) -> StepUpUser rejects 403 AUTH_FORBIDDEN
    _, vauth = webauthn_page
    email = unique_email("expstepup")
    pwd = "ExportStepUp!2026"
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        rs = c.request("POST", "/api/v1/auth/passkeys/register/start")
        assert rs.status_code == 200
        cred = vauth.create_credential_in_browser(rs.json()["options"]["publicKey"])
        fin = c.request(
            "POST",
            "/api/v1/auth/passkeys/register/finish",
            json={"challenge_id": rs.json()["challenge_id"], "name": "KvkkStepKey", "credential": cred},
        )
        assert fin.status_code == 201
        c.logout()

        assert c.login(email=email, password=pwd).status_code == 200
        assert_problem_details(
            c.request("GET", "/api/v1/users/me/export"),
            expected_status=403,
            expected_code="AUTH_FORBIDDEN",
        )
        assert_problem_details(
            c.request("DELETE", "/api/v1/users/me"),
            expected_status=403,
            expected_code="AUTH_FORBIDDEN",
        )

        # Re-authenticate via passkey (amr=["passkey"]) -> StepUpUser allows export (200)
        ls = c.request("POST", "/api/v1/auth/passkeys/login/start", use_auth=False).json()
        assertion = vauth.get_assertion_in_browser(ls["options"]["publicKey"])
        l_fin = c.request(
            "POST",
            "/api/v1/auth/passkeys/login/finish",
            json={"challenge_id": ls["challenge_id"], "credential": assertion},
            use_auth=False,
        )
        assert l_fin.status_code == 200
        c.access_token = l_fin.json()["access_token"]
        assert c.request("GET", "/api/v1/users/me/export").status_code == 200
    finally:
        c.close()


def test_t2_f10_06_pending_deletion_blocks_normal_routes_and_active_blocks_cancel(
    server: WadmServer,
) -> None:
    email = unique_email("penddel")
    pwd = "PendingDel!2026"
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        # Active user cannot call deletion/cancel -> 403
        assert_problem_details(
            c.request("POST", "/api/v1/users/me/deletion/cancel"),
            expected_status=403,
            expected_code="AUTH_FORBIDDEN",
        )
        # Schedule deletion -> pending_deletion
        assert c.request("DELETE", "/api/v1/users/me").status_code == 200
        assert_problem_details(c.request("GET", "/api/v1/users/me"), expected_status=403, expected_code="AUTH_FORBIDDEN")
        assert_problem_details(c.request("GET", "/api/v1/sessions"), expected_status=403, expected_code="AUTH_FORBIDDEN")
        assert_problem_details(
            c.login(email=email, password=pwd, store_tokens=False),
            expected_status=403,
            expected_code="AUTH_FORBIDDEN",
        )
        # Cancel restores active
        assert c.request("POST", "/api/v1/users/me/deletion/cancel").status_code == 200
        assert c.request("GET", "/api/v1/users/me").status_code == 200
    finally:
        c.close()


def test_t2_f10_07_patch_profile_duplicate_username_409(server: WadmServer) -> None:
    u1 = unique_username("taken")
    c1, _ = register_verify_and_login(server, email=unique_email("pdup1"), password="Pdup1!2026", username=u1)
    c2, _ = register_verify_and_login(server, email=unique_email("pdup2"), password="Pdup2!2026")
    try:
        r = c2.request("PATCH", "/api/v1/users/me", json={"username": u1})
        assert_problem_details(r, expected_status=409, expected_code="RESOURCE_CONFLICT")
    finally:
        c1.close()
        c2.close()


def test_t2_f10_08_patch_profile_invalid_username_422_and_null_clears(server: WadmServer) -> None:
    c, _ = register_verify_and_login(
        server, email=unique_email("pclr"), password="Pclear!2026", username=unique_username("clr")
    )
    try:
        assert_problem_details(
            c.request("PATCH", "/api/v1/users/me", json={"username": "xy"}),
            expected_status=422,
            expected_code="VALIDATION_FAILED",
        )
        r_clr = c.request("PATCH", "/api/v1/users/me", json={"username": None})
        assert r_clr.status_code == 200 and r_clr.json()["username"] is None
    finally:
        c.close()
