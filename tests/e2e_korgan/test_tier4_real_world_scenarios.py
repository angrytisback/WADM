"""Tier 4 Real-World Application E2E Scenarios (S1-S10: API + Chromium Playwright UI)."""

from __future__ import annotations

import json
import os
import re
import signal
import time

import httpx
import pytest
from playwright.sync_api import Page, expect

from conftest import unique_email, unique_username
from lib.assertions import assert_problem_details, verify_jwt_with_jwks
from lib.client import KorganClient, WadmClient, register_verify_and_login
from lib.server import WadmServer
from lib.totp import generate_totp
from lib.webauthn_cdp import VirtualAuthenticator

pytestmark = pytest.mark.tier4


@pytest.mark.lifecycle
def test_s01_cold_start_zero_dependency_ops_and_persistence(
    fresh_isolated_server: WadmServer,
) -> None:
    """S1: Cold-start zero-dependency deployment, ops probes, bootstrap, audit verify, restart & SIGTERM."""
    srv = fresh_isolated_server
    for path in ("/api/health", "/health", "/health/live", "/health/ready", "/metrics", "/.well-known/jwks.json", "/openapi.json", "/docs"):
        r = httpx.get(f"{srv.base_url}{path}", timeout=5.0)
        assert r.status_code == 200, f"Ops route {path} failed: {r.status_code}"

    wadm = WadmClient(srv.base_url)
    try:
        wadm.ensure_admin_session()
        boot = wadm.bootstrap_korgan_superadmin(
            email="s1admin@korgan.local", password="S1SuperAdmin!2026", username="s1_super"
        )
        assert boot.status_code in (200, 201)
        assert wadm.request("GET", "/api/korgan/status").status_code == 200
        assert wadm.request("POST", "/api/korgan/audit/verify").json()["valid"] is True
    finally:
        wadm.close()

    jwks_before = httpx.get(f"{srv.base_url}/.well-known/jwks.json", timeout=5.0).json()
    srv.restart()
    jwks_after = httpx.get(f"{srv.base_url}/.well-known/jwks.json", timeout=5.0).json()
    assert jwks_before == jwks_after

    kc = KorganClient(srv.base_url)
    try:
        assert kc.login(email="s1admin@korgan.local", password="S1SuperAdmin!2026").status_code == 200
    finally:
        kc.close()

    exit_code = srv.stop(sig=signal.SIGTERM, timeout_secs=5.0)
    assert exit_code in (0, -signal.SIGTERM, 143)


def test_s02_onboarding_multidevice_refresh_rotation_and_password_recovery(
    server: WadmServer,
) -> None:
    """S2: Register -> email verify -> Device A web + Device B cli -> revoke B -> refresh A -> forgot/reset."""
    email = unique_email("s02")
    p1 = "Scenario02A!2026"
    p2 = "Scenario02B!2026"

    c_web = KorganClient(server.base_url, client_type="web", origin=server.base_url, device_name="Browser-A")
    c_cli = KorganClient(server.base_url, client_type="cli", device_name="Terminal-B")
    try:
        assert c_web.register(email=email, password=p1, username=unique_username("s2")).status_code == 201
        tok = server.wait_for_email_token(recipient=email, kind="verify")
        assert c_web.verify_email(tok).status_code == 200

        assert c_web.login(email=email, password=p1, device_name="Browser-A").status_code == 200
        sid_cli = c_cli.login(email=email, password=p1, device_name="Terminal-B").json()["session_id"]

        sessions = c_web.request("GET", "/api/v1/sessions").json()
        assert len(sessions) == 2
        assert c_web.request("DELETE", f"/api/v1/sessions/{sid_cli}").status_code == 204
        assert c_cli.request("GET", "/api/v1/users/me").status_code == 401

        assert c_web.refresh().status_code == 200
        assert c_web.request("POST", "/api/v1/password/forgot", json={"email": email}, use_auth=False).status_code == 200
        rtok = server.wait_for_email_token(recipient=email, kind="reset")
        assert c_web.request("POST", "/api/v1/password/reset", json={"token": rtok, "new_password": p2}, use_auth=False).status_code == 200

        assert c_web.request("GET", "/api/v1/users/me").status_code == 401
        assert c_cli.login(email=email, password=p2).status_code == 200
    finally:
        c_web.close()
        c_cli.close()


def test_s03_totp_mfa_lifecycle_and_backup_code_recovery(server: WadmServer) -> None:
    """S3: TOTP setup/enable -> login TOTP -> step-up password change -> backup code login -> replay fail -> disable."""
    email = unique_email("s03")
    p1 = "Scenario03A!2026"
    p2 = "Scenario03B!2026"
    c, _ = register_verify_and_login(server, email=email, password=p1)
    try:
        # Ensure we are not right at the end of a 30s TOTP step so {-1, 0, +1} skew codes stay valid
        rem = time.time() % 30.0
        if rem > 24.0:
            time.sleep(30.5 - rem)
        t0 = time.time()

        secret = c.request("POST", "/api/v1/mfa/setup").json()["secret"]
        codes = c.request(
            "POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret, timestamp=t0 - 30)}
        ).json()["backup_codes"]
        assert len(codes) == 10
        c.logout()

        chal1 = c.login(email=email, password=p1, store_tokens=False).json()
        assert c.mfa_verify(mfa_ticket=chal1["mfa_ticket"], code=generate_totp(secret, timestamp=t0)).status_code == 200
        assert c.request("POST", "/api/v1/password/change", json={"current_password": p1, "new_password": p2}).status_code == 200
        c.logout()

        # Backup code login
        chal2 = c.login(email=email, password=p2, store_tokens=False).json()
        assert c.mfa_verify(mfa_ticket=chal2["mfa_ticket"], code=codes[0]).status_code == 200
        c.logout()

        # Backup code replay fails
        chal3 = c.login(email=email, password=p2, store_tokens=False).json()
        assert_problem_details(
            c.mfa_verify(mfa_ticket=chal3["mfa_ticket"], code=codes[0], store_tokens=False),
            expected_status=401,
        )

        # Complete login with a fresh MFA ticket + TOTP (distinct +1 skew step to respect 120s anti-replay lock)
        # Note: mfa_ticket is single-use and was atomically consumed by the failed replay attempt above.
        chal4 = c.login(email=email, password=p2, store_tokens=False).json()
        assert c.mfa_verify(mfa_ticket=chal4["mfa_ticket"], code=generate_totp(secret, timestamp=t0 + 30)).status_code == 200
        assert c.request("POST", "/api/v1/mfa/disable", json={"current_password": p2}).status_code == 200
        assert c.request("GET", "/api/v1/users/me").json()["mfa_enabled"] is False
    finally:
        c.close()


@pytest.mark.browser
def test_s04_passwordless_webauthn_passkey_e2e_chromium_cdp(
    server: WadmServer, webauthn_page: tuple[Page, VirtualAuthenticator]
) -> None:
    """S4: Real WebAuthn Passkey registration & passwordless sign-in via Chromium CDP UI + API."""
    page, vauth = webauthn_page
    email = unique_email("s04")
    pwd = "Scenario04!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    # Log in via UI -> AccountSecurity -> Register Passkey -> Logout -> Sign in with Passkey
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(pwd)
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url):
        page.get_by_role("button", name=re.compile(r"(sign in|login|giriş)", re.I)).first.click()

    page.get_by_role("button", name=re.compile(r"(account|security|hesap|güvenlik)", re.I)).first.click()
    with page.expect_response(lambda r: "/api/v1/auth/passkeys/register/finish" in r.url) as r_reg:
        page.get_by_role("button", name=re.compile(r"(add passkey|register passkey|passkey ekle)", re.I)).first.click()
    assert r_reg.value.status == 201
    assert len(vauth.get_credentials()) >= 1

    # Logout and sign back in passwordlessly with Passkey
    page.get_by_role("button", name=re.compile(r"(sign out|logout|çıkış)", re.I)).first.click()
    with page.expect_response(lambda r: "/api/v1/auth/passkeys/login/finish" in r.url) as r_pk_login:
        page.get_by_role("button", name=re.compile(r"(passkey|webauthn)", re.I)).first.click()
    assert r_pk_login.value.status == 200
    assert page.evaluate("async () => (await fetch('/api/v1/users/me/export')).status") == 200


def test_s05_kvkk_gdpr_compliance_export_deletion_and_cancel(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    """S5: KVKK export -> schedule deletion -> pending_deletion restriction -> cancel -> restore & audit verify."""
    email = unique_email("s05")
    pwd = "Scenario05!Secret!"
    c, _ = register_verify_and_login(server, email=email, password=pwd, username=unique_username("s5"))
    try:
        bundle = c.request("GET", "/api/v1/users/me/export").json()
        assert bundle["profile"]["email"] == email.lower()
        assert pwd not in json.dumps(bundle)

        assert c.request("DELETE", "/api/v1/users/me").json()["status"] == "pending_deletion"
        assert c.request("GET", "/api/v1/users/me").status_code == 403
        assert c.login(email=email, password=pwd, store_tokens=False).status_code == 403

        assert c.request("POST", "/api/v1/users/me/deletion/cancel").json()["status"] == "active"
        assert c.request("GET", "/api/v1/users/me").status_code == 200
        time.sleep(0.3)
        assert wadm_admin.request("POST", "/api/korgan/audit/verify").json()["valid"] is True
    finally:
        c.close()


def test_s06_realtime_gateway_ws_ticket_lifecycle(server: WadmServer) -> None:
    """S6: Issue WS ticket -> verify via gateway secret -> single-use replay reject -> logout revokes unused ticket."""
    c, data = register_verify_and_login(server, email=unique_email("s06"), password="Scenario06!2026")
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
        assert v1.json()["sub"] == data["register"]["user_id"]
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


def test_s07_security_incident_lockout_unlock_ban_unban_forensics(
    server: WadmServer, wadm_admin: WadmClient, superadmin_client: KorganClient
) -> None:
    """S7: Brute-force lockout -> admin unlock -> victim login -> ban -> reject -> unban -> audit trail verify."""
    email = unique_email("s07")
    pwd = "Scenario07!2026"
    victim, data = register_verify_and_login(server, email=email, password=pwd)
    uid = data["register"]["user_id"]
    victim.logout()
    try:
        for _ in range(5):
            victim.login(email=email, password="AttackerGuess!99", store_tokens=False)
        assert victim.login(email=email, password=pwd, store_tokens=False).status_code in (401, 403)

        assert wadm_admin.request("POST", f"/api/korgan/users/{uid}/unlock").status_code == 200
        assert victim.login(email=email, password=pwd).status_code == 200

        assert superadmin_client.request("POST", f"/api/v1/admin/users/{uid}/ban", json={"reason": "Compromised"}).status_code == 200
        assert victim.request("GET", "/api/v1/users/me").status_code in (401, 403)
        assert superadmin_client.request("POST", f"/api/v1/admin/users/{uid}/unban").status_code == 200
        assert victim.login(email=email, password=pwd).status_code == 200

        time.sleep(0.4)
        assert wadm_admin.request("POST", "/api/korgan/audit/verify").json()["valid"] is True
        assert wadm_admin.request("GET", "/api/korgan/audit-logs", params={"page": 1, "per_page": 20}).status_code == 200
    finally:
        victim.close()


@pytest.mark.browser
@pytest.mark.lifecycle
def test_s08_wadm_setup_and_korgan_iam_bootstrap_browser_walkthrough(
    fresh_isolated_server: WadmServer, page: Page
) -> None:
    """S8: Fresh WADM admin login -> WADM Dashboard non-regression -> IAM Overview -> Bootstrap Korgan -> Audit Verify."""
    wadm = WadmClient(fresh_isolated_server.base_url)
    try:
        token = wadm.ensure_admin_session()
    finally:
        wadm.close()

    page.goto(fresh_isolated_server.localhost_url, wait_until="domcontentloaded")
    page.context.add_cookies(
        [
            {
                "name": "wadm_token",
                "value": token,
                "url": fresh_isolated_server.localhost_url,
                "httpOnly": True,
                "sameSite": "Strict",
            }
        ]
    )
    page.goto(fresh_isolated_server.localhost_url, wait_until="domcontentloaded")
    expect(page.get_by_text(re.compile(r"(Dashboard|System|IAM Overview)", re.I)).first).to_be_visible(timeout=8000)

    page.get_by_text(re.compile(r"(IAM Overview|Identity & Access)", re.I)).first.click()
    boot_btn = page.get_by_role("button", name=re.compile(r"bootstrap", re.I)).first
    expect(boot_btn).to_be_visible(timeout=8000)
    expect(boot_btn).to_be_enabled()
    boot_btn.click()

    email_in = page.locator('input[type="email"], input[name="email"]').first
    pwd_in = page.locator('input[type="password"], input[name="password"]').first
    expect(email_in).to_be_visible(timeout=5000)
    expect(pwd_in).to_be_visible(timeout=5000)
    email_in.fill("s8admin@korgan.local")
    pwd_in.fill("S8Bootstrap!2026")
    with page.expect_response(lambda r: "/api/korgan/bootstrap" in r.url) as r_boot:
        page.get_by_role("button", name=re.compile(r"(create|bootstrap|submit|confirm)", re.I)).last.click()
    assert r_boot.value.status in (200, 201)

    with page.expect_response(lambda r: "/api/korgan/audit/verify" in r.url) as r_ver:
        page.get_by_role("button", name=re.compile(r"(verify.*audit|audit verify|zinciri doğrula)", re.I)).first.click()
    assert r_ver.value.status == 200 and r_ver.value.json().get("valid") is True
    expect(page.get_by_text(re.compile(r"(sqlite|ready|healthy)", re.I)).first).to_be_visible(timeout=5000)


@pytest.mark.browser
def test_s09_full_browser_self_service_journey(server: WadmServer, page: Page) -> None:
    """S9: Register in UI -> /verify-email -> Login -> Update Profile -> TOTP Wizard -> KVKK Export -> /reset-password."""
    email = unique_email("s09")
    p1 = "Scenario09A!2026"
    p2 = "Scenario09B!2026"

    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.get_by_role("button", name=re.compile(r"(register|sign up|create account|kayıt)", re.I)).first.click()
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(p1)
    with page.expect_response(lambda r: "/api/v1/auth/register" in r.url) as r_reg:
        page.locator('button[type="submit"]').first.click()
    assert r_reg.value.status == 201

    vtok = server.wait_for_email_token(recipient=email, kind="verify")
    with page.expect_response(lambda r: "/api/v1/auth/verify-email" in r.url) as r_ver:
        page.goto(f"{server.localhost_url}/verify-email?token={vtok}", wait_until="domcontentloaded")
    assert r_ver.value.status == 200

    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(p1)
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url):
        page.get_by_role("button", name=re.compile(r"(sign in|login|giriş)", re.I)).first.click()

    page.get_by_role("button", name=re.compile(r"(account|security|hesap|güvenlik)", re.I)).first.click()
    with page.expect_response(lambda r: "/api/v1/mfa/setup" in r.url) as r_mfa_setup:
        page.get_by_role("button", name=re.compile(r"(enable.*(mfa|2fa|totp)|setup.*(mfa|totp))", re.I)).first.click()
    secret = r_mfa_setup.value.json()["secret"]
    page.locator('input[name="code"], input[maxlength="6"]').first.fill(generate_totp(secret))
    with page.expect_response(lambda r: "/api/v1/mfa/enable" in r.url) as r_mfa_en:
        page.get_by_role("button", name=re.compile(r"(verify|confirm|enable|doğrula|etkinleştir)", re.I)).first.click()
    assert len(r_mfa_en.value.json()["backup_codes"]) == 10

    with page.expect_response(lambda r: "/api/v1/users/me/export" in r.url) as r_exp:
        page.get_by_role("button", name=re.compile(r"(export|download.*data|veri indir|dışa aktar)", re.I)).first.click()
    assert r_exp.value.status == 200

    # Forgot & Reset Password via URL route
    assert httpx.post(f"{server.base_url}/api/v1/password/forgot", json={"email": email}, timeout=5.0).status_code == 200
    rtok = server.wait_for_email_token(recipient=email, kind="reset")
    page.goto(f"{server.localhost_url}/reset-password?token={rtok}", wait_until="domcontentloaded")
    pwds = page.locator('input[type="password"]')
    pwds.first.fill(p2)
    if pwds.count() > 1:
        pwds.nth(1).fill(p2)
    with page.expect_response(lambda r: "/api/v1/password/reset" in r.url) as r_rst:
        page.locator('button[type="submit"]').first.click()
    assert r_rst.value.status == 200


@pytest.mark.browser
def test_s10_admin_backoffice_isolation_stress_and_scalar_docs(
    server: WadmServer,
    wadm_admin: WadmClient,
    _korgan_superadmin_creds: tuple[str, str],
    page: Page,
) -> None:
    """S10: WADM Admin -> Korgan 401 AuthContext isolation -> KorganUsersAdmin Ban/Unban -> /docs Scalar UI."""
    target_email = unique_email("s10target")
    kc, _ = register_verify_and_login(server, email=target_email, password="Scenario10!2026")
    kc.close()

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

    # Intentional Korgan 401 before Korgan login must NOT log out WADM admin session
    assert page.evaluate("async () => (await fetch('/api/v1/users/me', { headers: { 'X-Client-Type': 'web' } })).status") == 401
    assert page.evaluate("async () => (await fetch('/api/auth/me')).status") == 200

    # Sign into Korgan superadmin cookie session for /api/v1/admin/users* actions in KorganUsersAdmin
    sa_email, sa_pwd = _korgan_superadmin_creds
    sa_status = page.evaluate(
        """async ({ email, password }) => {
            const res = await fetch('/api/v1/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-Client-Type': 'web' },
                credentials: 'include',
                body: JSON.stringify({ email, password })
            });
            return res.status;
        }""",
        {"email": sa_email, "password": sa_pwd},
    )
    assert sa_status == 200
    page.goto(server.localhost_url, wait_until="domcontentloaded")

    page.get_by_text(re.compile(r"(Users|Kullanıcılar)", re.I)).first.click()
    iam_tab = page.get_by_role("button", name=re.compile(r"(IAM Users|Korgan)", re.I)).first
    if iam_tab.count() > 0:
        iam_tab.click()
    row = page.locator("tr", has_text=target_email).first
    expect(row).to_be_visible(timeout=8000)

    row.get_by_role("button", name=re.compile(r"^ban$|ban user|yasakla", re.I)).first.click()
    confirm = page.get_by_role("button", name=re.compile(r"(confirm|ban user|onayla)", re.I)).last
    expect(confirm).to_be_visible(timeout=5000)
    with page.expect_response(lambda r: "/ban" in r.url) as r_ban:
        confirm.click()
    assert r_ban.value.status == 200

    # Unban target
    with page.expect_response(lambda r: "/unban" in r.url) as r_unban:
        page.locator("tr", has_text=target_email).first.get_by_role(
            "button", name=re.compile(r"unban|kaldır", re.I)
        ).first.click()
    assert r_unban.value.status == 200

    # Open Scalar API docs (verify served HTML directly so external CDN hydration latency never flakes)
    docs_resp = page.goto(f"{server.localhost_url}/docs", wait_until="domcontentloaded")
    assert docs_resp is not None and docs_resp.status == 200
    assert re.search(r"(korgan|auth|openapi|scalar)", page.content(), re.I) is not None
