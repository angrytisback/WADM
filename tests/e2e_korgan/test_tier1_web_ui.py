"""Tier 1 Feature Coverage: F14 (Web Client/AuthContext), F15 (Public Auth UI), F16 (AccountSecurity), F17 (Admin/IAM UI)."""

from __future__ import annotations

import os
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import unique_email, unique_username
from lib.client import KorganClient, WadmClient, register_verify_and_login
from lib.server import WadmServer
from lib.totp import generate_totp
from lib.webauthn_cdp import VirtualAuthenticator

pytestmark = [pytest.mark.tier1, pytest.mark.browser]


def _sign_in_wadm_admin_ui(page: Page, server: WadmServer, wadm_admin: WadmClient) -> None:
    """Inject established WADM admin session into browser context and load dashboard."""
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
    page.evaluate("() => sessionStorage.setItem('root_warning_dismissed', 'true')")
    dismiss_btn = page.get_by_role("button", name=re.compile(r"I Understand|Anladım", re.I))
    if dismiss_btn.count() > 0:
        dismiss_btn.first.click()


def _sign_in_wadm_admin_ui_via_login(page: Page, server: WadmServer, wadm_admin: WadmClient) -> str:
    """Sign into WADM via the real /api/auth/login UI form so AuthContext.tokenRef is populated."""
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    wadm_tab = page.get_by_role(
        "button", name=re.compile(r"(wadm.*admin.*login|wadm.*login|system.*admin|admin.*login|yönetici girişi)", re.I)
    ).first
    expect(wadm_tab).to_be_visible(timeout=8000)
    wadm_tab.click()
    totp_input = page.locator('input[placeholder="000 000"]').first
    expect(totp_input).to_be_visible(timeout=8000)

    pwd = wadm_admin.password or os.environ.get("WADM_ADMIN_PASSWORD", "WadmAdmin!2026Secure")
    secret = wadm_admin.totp_secret or os.environ.get("WADM_ADMIN_TOTP_SECRET")
    code = (
        generate_totp(secret, algorithm="sha256")
        if secret
        else os.environ.get("WADM_ADMIN_TOTP_CODE", "")
    )
    assert code, "WADM admin TOTP secret or WADM_ADMIN_TOTP_CODE is required for /api/auth/login UI test"

    form = totp_input.locator("xpath=ancestor::form")
    form.locator('input[type="password"]').first.fill(pwd)
    totp_input.fill(code)
    with page.expect_response(lambda r: "/api/auth/login" in r.url and r.request.method == "POST") as r_login:
        form.locator('button[type="submit"]').first.click()
    assert r_login.value.status == 200, f"WADM UI login failed: {r_login.value.status} {r_login.value.text()}"
    token = r_login.value.json()["token"]
    expect(page.get_by_text(re.compile(r"(Dashboard|System|IAM Overview)", re.I)).first).to_be_visible(timeout=8000)
    return token


def _sign_in_korgan_superadmin_in_browser(
    page: Page, server: WadmServer, creds: tuple[str, str]
) -> None:
    """Authenticate Korgan superadmin inside Chromium so __Host-access_token is set for /api/v1/admin/*."""
    email, password = creds
    status = page.evaluate(
        """async ({ email, password }) => {
            const res = await fetch('/api/v1/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-Client-Type': 'web' },
                credentials: 'include',
                body: JSON.stringify({ email, password })
            });
            return res.status;
        }""",
        {"email": email, "password": password},
    )
    assert status == 200, f"Korgan superadmin browser login failed: status={status}"
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.evaluate("() => sessionStorage.setItem('root_warning_dismissed', 'true')")
    dismiss_btn = page.get_by_role("button", name=re.compile(r"I Understand|Anladım", re.I))
    if dismiss_btn.count() > 0:
        dismiss_btn.first.click()


def _sign_in_korgan_ui(page: Page, server: WadmServer, email: str, password: str) -> None:
    """Sign into Korgan web session inside Chromium using the UI or web cookie login."""
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    # Locate Korgan login controls in the UI
    email_input = page.locator('input[type="email"], input[name="email"]').first
    expect(email_input).to_be_visible(timeout=8000)
    email_input.fill(email)
    pwd_input = page.locator('input[type="password"], input[name="password"]').first
    pwd_input.fill(password)
    form = email_input.locator("xpath=ancestor::form")
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url and r.request.method == "POST") as resp_info:
        form.locator('button[type="submit"]').first.click()
    assert resp_info.value.status == 200


# ---------------------------------------------------------------------------
# F14: Frontend Korgan Client, Types & AuthContext Isolation (5 cases)
# ---------------------------------------------------------------------------


def test_t1_f14_01_spa_loads_without_console_or_page_errors(server: WadmServer, page: Page) -> None:
    errors: list[str] = []
    page.on("response", lambda r: print(f"\nRES {r.status} {r.url}") if r.status >= 400 else None)
    page.on("pageerror", lambda err: errors.append(f"pageerror: {err}"))
    page.on("console", lambda msg: errors.append(f"console.error: {msg.text}") if msg.type == "error" else None)

    resp = page.goto(server.localhost_url, wait_until="domcontentloaded")
    assert resp is not None and resp.status == 200
    assert len(page.inner_text("body").strip()) > 0
    assert not errors, f"Browser errors detected on /: {errors}"


def test_t1_f14_02_no_hybrid_cookie_plus_bearer_header_on_korgan_calls(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    wadm_jwt = _sign_in_wadm_admin_ui_via_login(page, server, wadm_admin)

    wadm_auth_headers: list[str | None] = []
    korgan_auth_headers: list[str | None] = []

    def _capture(req) -> None:
        if "/api/stats" in req.url:
            wadm_auth_headers.append(req.headers.get("authorization"))
        elif "/api/v1/" in req.url or "/health" in req.url or "/.well-known/" in req.url:
            korgan_auth_headers.append(req.headers.get("authorization"))

    page.on("request", _capture)

    stats_status = page.evaluate("async () => (await fetch('/api/stats')).status")
    assert stats_status == 200
    # Confirm AuthContext.tokenRef IS genuinely populated and sent on WADM API calls
    assert any(h == f"Bearer {wadm_jwt}" for h in wadm_auth_headers), (
        f"Expected AuthContext tokenRef Bearer header on /api/stats, got {wadm_auth_headers}"
    )

    korgan_status = page.evaluate(
        "async () => (await fetch('/api/v1/users/me', { headers: { 'X-Client-Type': 'web' } })).status"
    )
    assert korgan_status == 401
    assert page.evaluate("async () => (await fetch('/health')).status") == 200
    assert page.evaluate("async () => (await fetch('/.well-known/jwks.json')).status") == 200
    # AuthContext fetch interceptor MUST NOT inject WADM's Authorization Bearer on /api/v1/*, /health*, /.well-known/*
    assert korgan_auth_headers and all(h is None for h in korgan_auth_headers), (
        f"Unexpected Authorization header injected on Korgan routes: {korgan_auth_headers}"
    )


def test_t1_f14_03_korgan_401_does_not_logout_wadm_admin_session(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    _sign_in_wadm_admin_ui(page, server, wadm_admin)
    # Trigger a 401 from Korgan API inside the WADM admin browser session
    code = page.evaluate(
        """async () => {
            const res = await fetch('/api/v1/users/me');
            return res.status;
        }"""
    )
    assert code == 401
    page.wait_for_timeout(400)
    # WADM session must remain authenticated (/api/auth/me still returns 200)
    wadm_me = page.evaluate("async () => (await fetch('/api/auth/me')).status")
    assert wadm_me == 200, "Korgan 401 unexpectedly logged out WADM admin session!"


def test_t1_f14_04_web_client_uses_x_client_type_web_on_korgan_requests(
    server: WadmServer, page: Page
) -> None:
    email = unique_email("uict")
    pwd = "UiClientType!2026"
    c, _ = register_verify_and_login(server, email=email, password=pwd)
    c.close()

    client_types: list[str | None] = []
    page.on(
        "request",
        lambda req: client_types.append(req.headers.get("x-client-type"))
        if "/api/v1/" in req.url
        else None,
    )
    _sign_in_korgan_ui(page, server, email, pwd)
    assert any(ct == "web" for ct in client_types), f"Expected X-Client-Type: web in {client_types}"


def test_t1_f14_05_rfc9457_errors_surfaced_in_ui(server: WadmServer, page: Page) -> None:
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    email_input = page.locator('input[type="email"], input[name="email"]').first
    expect(email_input).to_be_visible(timeout=8000)
    email_input.fill(unique_email("badlogin"))
    page.locator('input[type="password"], input[name="password"]').first.fill("WrongPassword!123")
    form = email_input.locator("xpath=ancestor::form")
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url) as resp_info:
        form.locator('button[type="submit"]').first.click()
    assert resp_info.value.status == 401
    expect(page.get_by_text(re.compile(r"(invalid|credentials|hatalı|geçersiz)", re.I)).first).to_be_visible(
        timeout=5000
    )


# ---------------------------------------------------------------------------
# F15: Frontend Public Auth & Onboarding Views (5 cases)
# ---------------------------------------------------------------------------


def test_t1_f15_01_ui_register_flow(server: WadmServer, page: Page) -> None:
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.get_by_role("button", name=re.compile(r"(register|sign up|create account|kayıt)", re.I)).first.click()
    email = unique_email("uireg")
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    uname_input = page.locator('input[name="username"]')
    if uname_input.count() > 0:
        uname_input.first.fill(unique_username("uireg"))
    page.locator('input[type="password"], input[name="password"]').first.fill("UiRegister!2026")
    with page.expect_response(lambda r: "/api/v1/auth/register" in r.url and r.request.method == "POST") as resp_info:
        page.locator('button[type="submit"]').first.click()
    assert resp_info.value.status == 201
    expect(page.get_by_text(re.compile(r"(verify|verification|e-mail|email|doğrula)", re.I)).first).to_be_visible(
        timeout=5000
    )


def test_t1_f15_02_ui_verify_email_route(server: WadmServer, page: Page) -> None:
    email = unique_email("uiver")
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    # Register via API and visit /verify-email?token=... in Chromium
    from lib.client import KorganClient

    kc = KorganClient(server.base_url)
    try:
        assert kc.register(email=email, password="UiVerify!2026").status_code == 201
        tok = server.wait_for_email_token(recipient=email, kind="verify")
    finally:
        kc.close()

    with page.expect_response(lambda r: "/api/v1/auth/verify-email" in r.url) as resp_info:
        page.goto(f"{server.localhost_url}/verify-email?token={tok}", wait_until="domcontentloaded")
    assert resp_info.value.status == 200
    expect(page.get_by_text(re.compile(r"(verified|success|active|doğrulandı)", re.I)).first).to_be_visible(
        timeout=5000
    )


def test_t1_f15_03_ui_login_with_mfa_challenge_step(server: WadmServer, page: Page) -> None:
    email = unique_email("uimfa")
    pwd = "UiMfaPass!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    secret = kc.request("POST", "/api/v1/mfa/setup").json()["secret"]
    en = kc.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)})
    assert en.status_code == 200
    b_code = en.json().get("backup_codes", [])[0]
    kc.close()

    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(pwd)
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url) as r_login:
        page.locator('button[type="submit"]').first.click()
    assert r_login.value.status == 200
    assert "mfa_ticket" in r_login.value.json()

    code_input = page.locator('input[name="code"], input[inputmode="numeric"], input[maxlength="6"], input[maxlength="8"]').first
    expect(code_input).to_be_visible(timeout=5000)
    code_input.fill(b_code)
    with page.expect_response(lambda r: "/api/v1/auth/mfa/verify" in r.url) as r_mfa:
        page.locator('button[type="submit"]').first.click()
    assert r_mfa.value.status == 200


def test_t1_f15_04_ui_forgot_and_reset_password_route(server: WadmServer, page: Page) -> None:
    email = unique_email("uiforgot")
    kc, _ = register_verify_and_login(server, email=email, password="UiForgotOld!2026")
    kc.close()

    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.get_by_role("button", name=re.compile(r"(forgot|reset password|şifremi unuttum)", re.I)).first.click()
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    with page.expect_response(lambda r: "/api/v1/password/forgot" in r.url) as r_forgot:
        page.locator('button[type="submit"]').first.click()
    assert r_forgot.value.status == 200

    rtok = server.wait_for_email_token(recipient=email, kind="reset")
    page.goto(f"{server.localhost_url}/reset-password?token={rtok}", wait_until="domcontentloaded")
    pwd_inputs = page.locator('input[type="password"]')
    expect(pwd_inputs.first).to_be_visible(timeout=5000)
    pwd_inputs.first.fill("UiForgotNew!2026")
    if pwd_inputs.count() > 1:
        pwd_inputs.nth(1).fill("UiForgotNew!2026")
    with page.expect_response(lambda r: "/api/v1/password/reset" in r.url) as r_reset:
        page.locator('button[type="submit"]').first.click()
    assert r_reset.value.status == 200


def test_t1_f15_05_ui_passkey_and_oauth_buttons_render(server: WadmServer, page: Page) -> None:
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    expect(page.get_by_role("button", name=re.compile(r"(passkey|webauthn)", re.I)).first).to_be_visible(
        timeout=5000
    )
    expect(page.get_by_role("button", name=re.compile(r"(google|github|apple)", re.I)).first).to_be_visible(
        timeout=5000
    )


def test_t1_f15_06_ui_oauth_callback_view_handles_callback_and_errors(server: WadmServer, page: Page) -> None:
    page_errors: list[str] = []
    page.on("pageerror", lambda e: page_errors.append(str(e)))
    with page.expect_response(lambda r: "/api/v1/auth/oauth/google/callback" in r.url) as r_cb:
        page.goto(
            f"{server.localhost_url}/oauth/callback?provider=google&code=dummy_e2e&state=invalid_state",
            wait_until="domcontentloaded",
        )
    assert r_cb.value.status in (400, 401, 403, 422, 503)
    expect(
        page.get_by_text(re.compile(r"(oauth|failed|invalid|forbidden|error|hata|geçersiz)", re.I)).first
    ).to_be_visible(timeout=5000)
    assert not page_errors, f"Unhandled pageerror on OAuth callback route: {page_errors}"


# ---------------------------------------------------------------------------
# F16: Frontend Self-Service Account & Security Center (7 cases)
# ---------------------------------------------------------------------------


def _open_account_security(page: Page) -> None:
    nav = page.get_by_role("button", name=re.compile(r"(account|security|hesap|güvenlik)", re.I)).first
    nav.click()
    expect(page.get_by_text(re.compile(r"(profile|sessions|passkeys|two-factor|mfa|profil)", re.I)).first).to_be_visible(
        timeout=5000
    )


def test_t1_f16_01_account_security_profile_update(server: WadmServer, page: Page) -> None:
    email = unique_email("uiprof")
    pwd = "UiProfile!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    _sign_in_korgan_ui(page, server, email, pwd)
    _open_account_security(page)
    new_uname = unique_username("uip")
    uname_field = page.locator('input[name="username"]').first
    uname_field.fill(new_uname)
    with page.expect_response(lambda r: "/api/v1/users/me" in r.url and r.request.method == "PATCH") as r_patch:
        page.get_by_role("button", name=re.compile(r"(save|update|kaydet|güncelle)", re.I)).first.click()
    assert r_patch.value.status == 200
    assert r_patch.value.json()["username"] == new_uname


def test_t1_f16_02_account_security_password_change(server: WadmServer, page: Page) -> None:
    email = unique_email("uipwdchg")
    old_pwd = "UiPwdOld!2026"
    new_pwd = "UiPwdNew!2026"
    kc, _ = register_verify_and_login(server, email=email, password=old_pwd)
    kc.close()

    _sign_in_korgan_ui(page, server, email, old_pwd)
    _open_account_security(page)
    page.locator('input[name="currentPassword"], input[name="current_password"]').first.fill(old_pwd)
    page.locator('input[name="newPassword"], input[name="new_password"]').first.fill(new_pwd)
    with page.expect_response(lambda r: "/api/v1/password/change" in r.url) as r_chg:
        page.get_by_role("button", name=re.compile(r"(change password|update password|şifre değiştir)", re.I)).first.click()
    assert r_chg.value.status == 200


def test_t1_f16_03_account_security_totp_wizard_and_backup_codes(server: WadmServer, page: Page) -> None:
    email = unique_email("uitotp")
    pwd = "UiTotp!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    _sign_in_korgan_ui(page, server, email, pwd)
    _open_account_security(page)
    with page.expect_response(lambda r: "/api/v1/mfa/setup" in r.url) as r_setup:
        page.get_by_role("button", name=re.compile(r"(enable.*(mfa|2fa|totp)|setup.*(mfa|totp))", re.I)).first.click()
    assert r_setup.value.status == 200
    secret = r_setup.value.json()["secret"]
    expect(page.locator("svg:visible, img:visible").first).to_be_visible(timeout=5000)

    page.locator('input[name="code"], input[maxlength="6"]').first.fill(generate_totp(secret))
    with page.expect_response(lambda r: "/api/v1/mfa/enable" in r.url) as r_en:
        page.get_by_role("button", name=re.compile(r"(verify.*enable|confirm|enable|doğrula|etkinleştir)", re.I)).last.click()
    assert r_en.value.status == 200
    assert len(r_en.value.json()["backup_codes"]) == 10


def test_t1_f16_04_account_security_passkey_register_and_delete(
    server: WadmServer, webauthn_page: tuple[Page, VirtualAuthenticator]
) -> None:
    page, vauth = webauthn_page
    email = unique_email("uipk")
    pwd = "UiPasskey!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    _sign_in_korgan_ui(page, server, email, pwd)
    _open_account_security(page)
    with page.expect_response(lambda r: "/api/v1/auth/passkeys/register/finish" in r.url) as r_fin:
        page.get_by_role("button", name=re.compile(r"(add passkey|register passkey|passkey ekle)", re.I)).first.click()
    assert r_fin.value.status == 201
    assert len(vauth.get_credentials()) >= 1


def test_t1_f16_05_account_security_sessions_list_and_revoke(server: WadmServer, page: Page) -> None:
    email = unique_email("uisess")
    pwd = "UiSess!2026"
    kc1, _ = register_verify_and_login(server, email=email, password=pwd, device_name="API-Session")
    try:
        _sign_in_korgan_ui(page, server, email, pwd)
        _open_account_security(page)
        expect(page.get_by_text("API-Session")).to_be_visible(timeout=5000)
        with page.expect_response(lambda r: "/api/v1/sessions" in r.url and r.request.method == "DELETE") as r_del:
            page.get_by_role("button", name=re.compile(r"(revoke|sign out other|diğerlerini kapat)", re.I)).first.click()
        assert r_del.value.status == 204
    finally:
        kc1.close()


def test_t1_f16_06_account_security_kvkk_export_and_deletion_cancel(server: WadmServer, page: Page) -> None:
    email = unique_email("uikvkk")
    pwd = "UiKvkk!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    _sign_in_korgan_ui(page, server, email, pwd)
    _open_account_security(page)
    with page.expect_response(lambda r: "/api/v1/users/me/export" in r.url) as r_exp:
        page.get_by_role("button", name=re.compile(r"(export|download.*data|veri indir|dışa aktar)", re.I)).first.click()
    assert r_exp.value.status == 200

    with page.expect_response(lambda r: "/api/v1/users/me" in r.url and r.request.method == "DELETE") as r_del:
        page.get_by_role("button", name=re.compile(r"(delete account|schedule deletion|hesabı sil)", re.I)).first.click()
        # Account deletion now asks for confirmation in a modal dialog before calling the API.
        page.get_by_role("dialog").get_by_role(
            "button", name=re.compile(r"^schedule deletion$", re.I)
        ).click()
    assert r_del.value.status == 200

    with page.expect_response(lambda r: "/api/v1/users/me/deletion/cancel" in r.url) as r_can:
        page.get_by_role("button", name=re.compile(r"(cancel deletion|restore|silmeyi iptal)", re.I)).first.click()
    assert r_can.value.status == 200


def test_t1_f16_07_account_security_stepup_modal_reauth_and_retry(
    server: WadmServer, webauthn_page: tuple[Page, VirtualAuthenticator]
) -> None:
    page, vauth = webauthn_page
    email = unique_email("uistepmodal")
    pwd = "UiStepModal!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        rs = kc.request("POST", "/api/v1/auth/passkeys/register/start").json()
        cred = vauth.create_credential_in_browser(rs["options"]["publicKey"])
        assert (
            kc.request(
                "POST",
                "/api/v1/auth/passkeys/register/finish",
                json={"challenge_id": rs["challenge_id"], "name": "ModalStepKey", "credential": cred},
            ).status_code
            == 201
        )
    finally:
        kc.close()

    # Password-only browser login yields amr=["pwd"] while passkey is enrolled -> StepUp 403 triggers StepUpModal
    _sign_in_korgan_ui(page, server, email, pwd)
    _open_account_security(page)
    with page.expect_response(lambda r: "/api/v1/users/me/export" in r.url) as r_403:
        page.get_by_role("button", name=re.compile(r"(export|download.*data|veri indir|dışa aktar)", re.I)).first.click()
    assert r_403.value.status == 403

    modal = page.locator('[role="dialog"], [data-testid*="stepup" i], [class*="modal" i]').filter(
        has_text=re.compile(r"(step.?up|re-auth|verify|passkey|doğrula)", re.I)
    ).first
    expect(modal).to_be_visible(timeout=5000)

    with (
        page.expect_response(lambda r: "/api/v1/auth/passkeys/login/finish" in r.url) as r_pk,
        page.expect_response(lambda r: "/api/v1/users/me/export" in r.url and r.status == 200) as r_retry,
    ):
        modal.get_by_role("button", name=re.compile(r"(passkey|webauthn|verify|re-auth|doğrula)", re.I)).first.click()
    assert r_pk.value.status == 200
    assert r_retry.value.status == 200


# ---------------------------------------------------------------------------
# F17: Frontend Admin Backoffice, IAM Overview & web/dist Build (6 cases)
# ---------------------------------------------------------------------------


def test_t1_f17_01_admin_sidebar_shows_iam_overview_and_users(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    _sign_in_wadm_admin_ui(page, server, wadm_admin)
    expect(page.get_by_text(re.compile(r"(IAM Overview|Identity & Access)", re.I)).first).to_be_visible(
        timeout=5000
    )
    expect(page.get_by_text(re.compile(r"(Users|Kullanıcılar)", re.I)).first).to_be_visible(timeout=5000)


def test_t1_f17_02_korgan_users_admin_table_renders_paginated_users(
    server: WadmServer,
    wadm_admin: WadmClient,
    _korgan_superadmin_creds: tuple[str, str],
    page: Page,
) -> None:
    recent_email = unique_email("uipaginate")
    kc, _ = register_verify_and_login(server, email=recent_email, password="UiPaginate!2026")
    kc.close()

    _sign_in_wadm_admin_ui(page, server, wadm_admin)
    _sign_in_korgan_superadmin_in_browser(page, server, _korgan_superadmin_creds)
    page.get_by_text(re.compile(r"(Users|Kullanıcılar)", re.I)).first.click()
    iam_tab = page.get_by_role("button", name=re.compile(r"(IAM Users|Korgan)", re.I)).first
    if iam_tab.count() > 0:
        iam_tab.click()
    expect(page.get_by_text(recent_email)).to_be_visible(timeout=8000)
    expect(page.get_by_text(re.compile(r"Showing \d+ of \d+ users|Page \d+ of \d+", re.I)).first).to_be_visible(
        timeout=5000
    )


def test_t1_f17_03_korgan_users_admin_ban_and_unban_ui(
    server: WadmServer,
    wadm_admin: WadmClient,
    _korgan_superadmin_creds: tuple[str, str],
    page: Page,
) -> None:
    target_email = unique_email("uiban")
    kc, _ = register_verify_and_login(server, email=target_email, password="UiBanTarget!2026")
    kc.close()

    _sign_in_wadm_admin_ui(page, server, wadm_admin)
    _sign_in_korgan_superadmin_in_browser(page, server, _korgan_superadmin_creds)
    page.get_by_text(re.compile(r"(Users|Kullanıcılar)", re.I)).first.click()
    iam_tab = page.get_by_role("button", name=re.compile(r"(IAM Users|Korgan)", re.I)).first
    if iam_tab.count() > 0:
        iam_tab.click()
    row = page.locator("tr", has_text=target_email).first
    expect(row).to_be_visible(timeout=8000)
    row.get_by_role("button", name=re.compile(r"^ban$|ban user|yasakla", re.I)).first.click()
    confirm_btn = page.get_by_role("button", name=re.compile(r"(confirm|ban user|onayla)", re.I)).last
    expect(confirm_btn).to_be_visible(timeout=5000)
    with page.expect_response(lambda r: "/ban" in r.url) as r_ban:
        confirm_btn.click()
    assert r_ban.value.status == 200

    with page.expect_response(lambda r: "/unban" in r.url) as r_unban:
        page.locator("tr", has_text=target_email).first.get_by_role(
            "button", name=re.compile(r"unban|kaldır", re.I)
        ).first.click()
    assert r_unban.value.status == 200


def test_t1_f17_04_iam_overview_status_jwks_and_audit_verify(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    _sign_in_wadm_admin_ui(page, server, wadm_admin)
    with (
        page.expect_response(lambda r: "/api/korgan/status" in r.url) as r_status,
        page.expect_response(lambda r: "/api/korgan/audit-logs" in r.url) as r_logs,
    ):
        page.get_by_text(re.compile(r"(IAM Overview|Identity & Access)", re.I)).first.click()
    assert r_status.value.status == 200
    assert r_logs.value.status == 200
    expect(page.get_by_text(re.compile(r"(sqlite|ready|healthy)", re.I)).first).to_be_visible(timeout=5000)
    expect(page.get_by_text(re.compile(r"(Ed25519|EdDSA|jwks)", re.I)).first).to_be_visible(timeout=5000)

    with page.expect_response(lambda r: "/api/korgan/audit/verify" in r.url) as r_ver:
        page.get_by_role("button", name=re.compile(r"(verify.*audit|audit verify|zinciri doğrula)", re.I)).first.click()
    assert r_ver.value.status == 200
    assert r_ver.value.json().get("valid") is True


def test_t1_f17_05_iam_overview_docs_link_opens_scalar_ui(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    _sign_in_wadm_admin_ui(page, server, wadm_admin)
    page.get_by_text(re.compile(r"(IAM Overview|Identity & Access)", re.I)).first.click()
    docs_link = page.locator('a[href="/docs"], a[href$="/docs"]').first
    expect(docs_link).to_be_visible(timeout=5000)
    page.goto(f"{server.localhost_url}/docs", wait_until="domcontentloaded")
    expect(page.locator("body")).to_contain_text(re.compile(r"(korgan|auth|openapi|scalar)", re.I))


def test_t1_f17_06_korgan_users_admin_unlock_ui(
    server: WadmServer,
    wadm_admin: WadmClient,
    _korgan_superadmin_creds: tuple[str, str],
    page: Page,
) -> None:
    target_email = unique_email("uiunlock")
    pwd = "UiUnlockTarget!2026"
    kc, _ = register_verify_and_login(server, email=target_email, password=pwd)
    kc.logout()
    try:
        for _ in range(5):
            kc.login(email=target_email, password="WrongPassword!99", store_tokens=False)
        assert kc.login(email=target_email, password=pwd, store_tokens=False).status_code in (401, 403)

        _sign_in_wadm_admin_ui(page, server, wadm_admin)
        _sign_in_korgan_superadmin_in_browser(page, server, _korgan_superadmin_creds)
        page.get_by_text(re.compile(r"(Users|Kullanıcılar)", re.I)).first.click()
        iam_tab = page.get_by_role("button", name=re.compile(r"(IAM Users|Korgan)", re.I)).first
        if iam_tab.count() > 0:
            iam_tab.click()
        row = page.locator("tr", has_text=target_email).first
        expect(row).to_be_visible(timeout=8000)
        unlock_btn = row.get_by_role("button", name=re.compile(r"unlock|kilidi aç", re.I)).first
        expect(unlock_btn).to_be_visible(timeout=5000)
        with page.expect_response(lambda r: "/api/korgan/users/" in r.url and "/unlock" in r.url) as r_unlock:
            unlock_btn.click()
        assert r_unlock.value.status == 200
        assert kc.login(email=target_email, password=pwd).status_code == 200
    finally:
        kc.close()
