"""Tier 2 Boundary & Negative Cases: F14 (Web Isolation), F15 (Public UI), F16 (AccountSecurity), F17 (Admin UI & Assets)."""

from __future__ import annotations

import os
import re

import httpx
import pytest
from playwright.sync_api import Page, expect

from conftest import unique_email, unique_username
from lib.client import KorganClient, WadmClient, register_verify_and_login
from lib.server import WadmServer
from lib.totp import generate_totp
from lib.webauthn_cdp import VirtualAuthenticator

pytestmark = [pytest.mark.tier2, pytest.mark.browser]


def _inject_wadm_session(page: Page, server: WadmServer, wadm_admin: WadmClient) -> None:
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
    """Sign into WADM via /api/auth/login UI form so AuthContext.tokenRef is populated."""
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
    page.evaluate("() => sessionStorage.setItem('root_warning_dismissed', 'true')")
    dismiss_btn = page.get_by_role("button", name=re.compile(r"I Understand|Anladım", re.I))
    if dismiss_btn.count() > 0:
        dismiss_btn.first.click()
    return token


def _sign_in_korgan_superadmin_in_browser(
    page: Page, server: WadmServer, creds: tuple[str, str]
) -> None:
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


def _login_korgan_ui(page: Page, server: WadmServer, email: str, password: str) -> None:
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    email_input = page.locator('input[type="email"], input[name="email"]').first
    email_input.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(password)
    form = email_input.locator("xpath=ancestor::form")
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url) as r_info:
        form.locator('button[type="submit"]').first.click()
    assert r_info.value.status == 200
    assert r_info.value.status == 200


# ---------------------------------------------------------------------------
# F14: Frontend Client & AuthContext Isolation Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f14_01_422_validation_error_preserves_wadm_session(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    _inject_wadm_session(page, server, wadm_admin)
    res = page.evaluate(
        """async () => {
            const r = await fetch('/api/v1/auth/register', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-Client-Type': 'web' },
                body: JSON.stringify({ email: 'bad', password: '123' })
            });
            return { status: r.status, body: await r.json() };
        }"""
    )
    assert res["status"] == 422
    assert res["body"]["code"] == "VALIDATION_FAILED"
    assert page.evaluate("async () => (await fetch('/api/auth/me')).status") == 200


def test_t2_f14_02_429_rate_limit_header_readable_in_browser(server: WadmServer, page: Page) -> None:
    # Verify RateLimit-* headers are exposed to browser JS via CORS/fetch
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    hdrs = page.evaluate(
        """async () => {
            const r = await fetch('/api/v1/users/me', { headers: { 'X-Client-Type': 'web' } });
            return {
                status: r.status,
                limit: r.headers.get('ratelimit-limit'),
                remaining: r.headers.get('ratelimit-remaining'),
            };
        }"""
    )
    assert hdrs["status"] == 401
    assert hdrs["limit"] is not None and hdrs["remaining"] is not None


def test_t2_f14_03_403_stepup_does_not_drop_korgan_session(
    server: WadmServer, webauthn_page: tuple[Page, VirtualAuthenticator]
) -> None:
    page, vauth = webauthn_page
    email = unique_email("uistep")
    pwd = "UiStepUp!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    try:
        rs = kc.request("POST", "/api/v1/auth/passkeys/register/start").json()
        cred = vauth.create_credential_in_browser(rs["options"]["publicKey"])
        assert (
            kc.request(
                "POST",
                "/api/v1/auth/passkeys/register/finish",
                json={"challenge_id": rs["challenge_id"], "name": "BoundaryStepKey", "credential": cred},
            ).status_code
            == 201
        )
    finally:
        kc.close()

    # Password-only UI login yields amr=["pwd"] while passkey is enrolled
    _login_korgan_ui(page, server, email, pwd)
    _open_security_center(page)
    # Trigger a real 403 AUTH_FORBIDDEN StepUp rejection in the browser UI
    with page.expect_response(lambda r: "/api/v1/users/me/export" in r.url) as r_stepup:
        page.get_by_role("button", name=re.compile(r"(export|download.*data|veri indir|dışa aktar)", re.I)).first.click()
    assert r_stepup.value.status == 403
    assert r_stepup.value.json().get("code") == "AUTH_FORBIDDEN"

    # StepUpModal / re-auth prompt must surface and Korgan session must stay alive (200 on /users/me)
    expect(
        page.get_by_text(re.compile(r"(step.?up|re-auth|verify|passkey|forbidden|doğrula)", re.I)).first
    ).to_be_visible(timeout=5000)
    status = page.evaluate("async () => (await fetch('/api/v1/users/me', { headers: { 'X-Client-Type': 'web' } })).status")
    assert status == 200


def test_t2_f14_04_wadm_401_on_api_stats_still_logs_out_wadm_while_korgan_401_does_not(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    wadm_jwt = _sign_in_wadm_admin_ui_via_login(page, server, wadm_admin)

    # 1. Korgan /api/v1/* 401 must NOT log out the authenticated WADM session
    s_korgan = page.evaluate(
        "async () => (await fetch('/api/v1/users/me', { headers: { 'X-Client-Type': 'web' } })).status"
    )
    assert s_korgan == 401
    page.wait_for_timeout(400)
    assert page.evaluate("async () => (await fetch('/api/auth/me')).status") == 200
    expect(page.get_by_text(re.compile(r"(Dashboard|System|IAM Overview)", re.I)).first).to_be_visible(timeout=5000)

    # 2. Revoke the WADM JWT server-side so /api/stats returns a real 401 -> AuthContext MUST log out WADM
    revoke_resp = httpx.post(
        f"{server.base_url}/api/auth/logout",
        headers={"Authorization": f"Bearer {wadm_jwt}"},
        timeout=5.0,
    )
    assert revoke_resp.status_code == 200
    s_stats = page.evaluate("async () => (await fetch('/api/stats')).status")
    assert s_stats == 401
    expect(page.locator('input[placeholder="000 000"], input[type="password"]').first).to_be_visible(timeout=5000)
    assert page.evaluate("async () => (await fetch('/api/auth/me')).status") == 401


def test_t2_f14_05_browser_sends_allowed_origin_on_state_changing_korgan_requests(
    server: WadmServer, page: Page
) -> None:
    email = unique_email("uiorig")
    pwd = "UiOrigin!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    seen_origins: list[str | None] = []
    page.on(
        "request",
        lambda req: seen_origins.append(req.headers.get("origin") or (req.headers.get("referer", "").split("/api")[0].rstrip("/") if req.headers.get("referer") else None))
        if "/api/v1/" in req.url and req.method in ("POST", "PATCH", "DELETE")
        else None,
    )
    _login_korgan_ui(page, server, email, pwd)
    assert any(o == server.localhost_url for o in seen_origins), f"Expected Origin={server.localhost_url}, got {seen_origins}"


# ---------------------------------------------------------------------------
# F15: Frontend Public Auth Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f15_01_ui_register_rejects_short_password_and_invalid_email(server: WadmServer, page: Page) -> None:
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.get_by_role("button", name=re.compile(r"(register|sign up|create account|kayıt)", re.I)).first.click()
    page.locator('input[type="email"], input[name="email"]').first.fill("invalid-email")
    page.locator('input[type="password"], input[name="password"]').first.fill("short")
    page.locator('button[type="submit"]').first.click()
    # Either HTML5/client validation blocks submit or server returns 422; confirm user is NOT logged in
    expect(page.locator('input[type="email"], input[name="email"]').first).to_be_visible(timeout=3000)


def test_t2_f15_02_ui_login_wrong_password_no_pageerror(server: WadmServer, page: Page) -> None:
    page_errors: list[str] = []
    page.on("pageerror", lambda e: page_errors.append(str(e)))
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.locator('input[type="email"], input[name="email"]').first.fill(unique_email("badui"))
    page.locator('input[type="password"], input[name="password"]').first.fill("WrongPass!2026")
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url) as r_info:
        page.locator('button[type="submit"]').first.click()
    assert r_info.value.status == 401
    assert not page_errors


def test_t2_f15_03_ui_verify_email_invalid_token_shows_error(server: WadmServer, page: Page) -> None:
    with page.expect_response(lambda r: "/api/v1/auth/verify-email" in r.url) as r_info:
        page.goto(f"{server.localhost_url}/verify-email?token=invalid_tok_e2e", wait_until="domcontentloaded")
    assert r_info.value.status == 401
    expect(page.get_by_text(re.compile(r"(invalid|expired|failed|geçersiz|hata)", re.I)).first).to_be_visible(
        timeout=5000
    )


def test_t2_f15_04_ui_reset_password_invalid_token_shows_error(server: WadmServer, page: Page) -> None:
    page.goto(f"{server.localhost_url}/reset-password?token=invalid_tok_e2e", wait_until="domcontentloaded")
    pwd_inputs = page.locator('input[type="password"]')
    expect(pwd_inputs.first).to_be_visible(timeout=5000)
    pwd_inputs.first.fill("ValidNewPass!2026")
    if pwd_inputs.count() > 1:
        pwd_inputs.nth(1).fill("ValidNewPass!2026")
    with page.expect_response(lambda r: "/api/v1/password/reset" in r.url) as r_info:
        page.locator('button[type="submit"]').first.click()
    assert r_info.value.status == 401
    expect(page.get_by_text(re.compile(r"(invalid|expired|failed|geçersiz|hata)", re.I)).first).to_be_visible(
        timeout=5000
    )


def test_t2_f15_05_ui_mfa_accepts_8_char_backup_code(server: WadmServer, page: Page) -> None:
    email = unique_email("uibk")
    pwd = "UiBackup!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    secret = kc.request("POST", "/api/v1/mfa/setup").json()["secret"]
    codes = kc.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)}).json()["backup_codes"]
    kc.close()

    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(pwd)
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url):
        page.locator('button[type="submit"]').first.click()

    code_input = page.locator('input[name="code"], input[maxlength="6"], input[maxlength="8"]').first
    expect(code_input).to_be_visible(timeout=5000)
    code_input.fill(codes[0])
    with page.expect_response(lambda r: "/api/v1/auth/mfa/verify" in r.url) as r_mfa:
        page.locator('button[type="submit"]').first.click()
    assert r_mfa.value.status == 200


# ---------------------------------------------------------------------------
# F16: Frontend Self-Service Security Center Boundaries (5 cases)
# ---------------------------------------------------------------------------


def _open_security_center(page: Page) -> None:
    page.get_by_role("button", name=re.compile(r"(account|security|hesap|güvenlik)", re.I)).first.click()
    expect(page.get_by_text(re.compile(r"(profile|sessions|passkeys|two-factor|mfa|profil)", re.I)).first).to_be_visible(
        timeout=5000
    )


def test_t2_f16_01_ui_profile_invalid_and_duplicate_username_errors(server: WadmServer, page: Page) -> None:
    taken = unique_username("uitaken")
    k1, _ = register_verify_and_login(server, email=unique_email("uitk1"), password="UiTaken1!2026", username=taken)
    k1.close()

    email2 = unique_email("uitk2")
    pwd2 = "UiTaken2!2026"
    k2, _ = register_verify_and_login(server, email=email2, password=pwd2)
    k2.close()

    _login_korgan_ui(page, server, email2, pwd2)
    _open_security_center(page)
    uname_input = page.locator('input[name="username"]').first
    uname_input.fill("bad-name")
    with page.expect_response(lambda r: "/api/v1/users/me" in r.url and r.request.method == "PATCH") as r_422:
        page.get_by_role("button", name=re.compile(r"(save|update|kaydet|güncelle)", re.I)).first.click()
    assert r_422.value.status == 422

    uname_input.fill(taken)
    with page.expect_response(lambda r: "/api/v1/users/me" in r.url and r.request.method == "PATCH") as r_409:
        page.get_by_role("button", name=re.compile(r"(save|update|kaydet|güncelle)", re.I)).first.click()
    assert r_409.value.status == 409


def test_t2_f16_02_ui_password_history_error_displayed(server: WadmServer, page: Page) -> None:
    email = unique_email("uiphist")
    p1 = "UiHistPass1!2026"
    p2 = "UiHistPass2!2026"
    p3 = "UiHistPass3!2026"
    kc, _ = register_verify_and_login(server, email=email, password=p1)
    assert kc.request("POST", "/api/v1/password/change", json={"current_password": p1, "new_password": p2}).status_code == 200
    assert kc.request("POST", "/api/v1/password/change", json={"current_password": p2, "new_password": p3}).status_code == 200
    kc.close()

    _login_korgan_ui(page, server, email, p3)
    _open_security_center(page)
    page.locator('input[name="currentPassword"], input[name="current_password"]').first.fill(p3)
    page.locator('input[name="newPassword"], input[name="new_password"]').first.fill(p2)
    with page.expect_response(lambda r: "/api/v1/password/change" in r.url) as r_chg:
        page.get_by_role("button", name=re.compile(r"(change password|update password|şifre değiştir)", re.I)).first.click()
    assert r_chg.value.status == 422


def test_t2_f16_03_ui_totp_wrong_code_keeps_wizard_open(server: WadmServer, page: Page) -> None:
    email = unique_email("uitotpbad")
    pwd = "UiTotpBad!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    _login_korgan_ui(page, server, email, pwd)
    _open_security_center(page)
    with page.expect_response(lambda r: "/api/v1/mfa/setup" in r.url):
        page.get_by_role("button", name=re.compile(r"(enable.*(mfa|2fa|totp)|setup.*(mfa|totp))", re.I)).first.click()
    expect(page.get_by_text(re.compile(r"(Scan this QR code|authenticator app|secret key)", re.I)).first).to_be_visible(timeout=5000)

    page.locator('input[name="code"], input[maxlength="6"]').first.fill("000000")
    with page.expect_response(lambda r: "/api/v1/mfa/enable" in r.url) as r_en:
        page.get_by_role("button", name=re.compile(r"(verify.*enable|confirm|enable|doğrula|etkinleştir)", re.I)).last.click()
    assert r_en.value.status in (401, 422)
    expect(page.get_by_text(re.compile(r"(Scan this QR code|authenticator app|secret key)", re.I)).first).to_be_visible(timeout=3000)


def test_t2_f16_04_ui_disable_mfa_wrong_password_keeps_session(server: WadmServer, page: Page) -> None:
    email = unique_email("uidismfa")
    pwd = "UiDisMfa!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    secret = kc.request("POST", "/api/v1/mfa/setup").json()["secret"]
    resp_en = kc.request("POST", "/api/v1/mfa/enable", json={"code": generate_totp(secret)})
    assert resp_en.status_code == 200
    backup_code = resp_en.json()["backup_codes"][0]
    kc.close()

    page.goto(server.localhost_url, wait_until="domcontentloaded")
    page.locator('input[type="email"], input[name="email"]').first.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(pwd)
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url):
        page.locator('button[type="submit"]').first.click()
    page.locator('input[name="code"], input[maxlength="6"], input[maxlength="8"]').first.fill(backup_code)
    with page.expect_response(lambda r: "/api/v1/auth/mfa/verify" in r.url):
        page.locator('button[type="submit"]').first.click()

    _open_security_center(page)
    page.get_by_role("button", name=re.compile(r"(disable.*(mfa|2fa)|devre dışı)", re.I)).first.click()
    page.locator('input[type="password"]').last.fill("WrongDisablePass!999")
    with page.expect_response(lambda r: "/api/v1/mfa/disable" in r.url) as r_dis:
        page.get_by_role("button", name=re.compile(r"(confirm|disable|onayla)", re.I)).last.click()
    assert r_dis.value.status == 401
    # Session must remain alive
    assert page.evaluate("async () => (await fetch('/api/v1/users/me', { headers: { 'X-Client-Type': 'web' } })).status") == 200


def test_t2_f16_05_ui_kvkk_pending_deletion_banner_visible(server: WadmServer, page: Page) -> None:
    email = unique_email("uipend")
    pwd = "UiPending!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    # 1. Active user schedules deletion in AccountSecurity -> pending-deletion banner & Cancel button become visible
    _login_korgan_ui(page, server, email, pwd)
    _open_security_center(page)
    with page.expect_response(lambda r: "/api/v1/users/me" in r.url and r.request.method == "DELETE") as r_del:
        page.get_by_role("button", name=re.compile(r"(delete account|schedule deletion|hesabı sil)", re.I)).first.click()
        # Account deletion now asks for confirmation in a modal dialog before calling the API.
        page.get_by_role("dialog").get_by_role(
            "button", name=re.compile(r"^schedule deletion$", re.I)
        ).click()
    assert r_del.value.status == 200
    expect(
        page.get_by_text(re.compile(r"(pending.?deletion|scheduled|grace|silme|planlandı)", re.I)).first
    ).to_be_visible(timeout=5000)
    expect(
        page.get_by_role("button", name=re.compile(r"(cancel deletion|restore|silmeyi iptal)", re.I)).first
    ).to_be_visible(timeout=5000)

    # 2. Pending deletion user attempting fresh password login gets 403 and DOM error banner
    sign_out_btn = page.get_by_role("button", name=re.compile(r"(sign out|logout|çıkış)", re.I)).first
    if sign_out_btn.is_visible():
        sign_out_btn.click()
    else:
        page.evaluate("async () => { await fetch('/api/v1/auth/logout', { method: 'POST', credentials: 'include', headers: { 'X-Client-Type': 'web' } }); }")
    page.wait_for_timeout(300)
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    email_input = page.locator('input[type="email"], input[name="email"]').first
    expect(email_input).to_be_visible(timeout=5000)
    email_input.fill(email)
    page.locator('input[type="password"], input[name="password"]').first.fill(pwd)
    form = email_input.locator("xpath=ancestor::form")
    with page.expect_response(lambda r: "/api/v1/auth/login" in r.url) as r_login:
        form.locator('button[type="submit"]').first.click()
    assert r_login.value.status == 403
    expect(
        page.get_by_text(re.compile(r"(pending.?deletion|deletion|forbidden|disabled|silme|engellendi)", re.I)).first
    ).to_be_visible(timeout=5000)


# ---------------------------------------------------------------------------
# F17: Frontend Admin & Bundle Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f17_01_standard_user_cannot_access_admin_tabs(server: WadmServer, page: Page) -> None:
    email = unique_email("stduser")
    pwd = "StdUser!2026"
    kc, _ = register_verify_and_login(server, email=email, password=pwd)
    kc.close()

    _login_korgan_ui(page, server, email, pwd)
    expect(page.get_by_text(re.compile(r"IAM Overview", re.I))).to_have_count(0)


def test_t2_f17_02_korgan_users_admin_pagination_controls(
    server: WadmServer,
    wadm_admin: WadmClient,
    _korgan_superadmin_creds: tuple[str, str],
    page: Page,
) -> None:
    recent_email = unique_email("uipaginate2")
    kc, _ = register_verify_and_login(server, email=recent_email, password="UiPaginate2!2026")
    kc.close()

    _inject_wadm_session(page, server, wadm_admin)
    _sign_in_korgan_superadmin_in_browser(page, server, _korgan_superadmin_creds)
    page.get_by_text(re.compile(r"(Users|Kullanıcılar)", re.I)).first.click()
    iam_tab = page.get_by_role("button", name=re.compile(r"(IAM Users|Korgan)", re.I)).first
    if iam_tab.count() > 0:
        iam_tab.click()
    expect(page.get_by_text(recent_email)).to_be_visible(timeout=8000)
    prev_btn = page.get_by_role("button", name=re.compile(r"(prev|previous|önceki)", re.I)).first
    expect(prev_btn).to_be_visible(timeout=5000)
    expect(prev_btn).to_be_disabled()


def test_t2_f17_03_korgan_users_admin_long_ban_reason_handled(
    server: WadmServer,
    wadm_admin: WadmClient,
    _korgan_superadmin_creds: tuple[str, str],
    page: Page,
) -> None:
    target_email = unique_email("uilongban")
    kc, _ = register_verify_and_login(server, email=target_email, password="UiLongBan!2026")
    kc.close()

    _inject_wadm_session(page, server, wadm_admin)
    _sign_in_korgan_superadmin_in_browser(page, server, _korgan_superadmin_creds)
    page.get_by_text(re.compile(r"(Users|Kullanıcılar)", re.I)).first.click()
    iam_tab = page.get_by_role("button", name=re.compile(r"(IAM Users|Korgan)", re.I)).first
    if iam_tab.count() > 0:
        iam_tab.click()
    row = page.locator("tr", has_text=target_email).first
    expect(row).to_be_visible(timeout=8000)
    row.get_by_role("button", name=re.compile(r"^ban$|ban user|yasakla", re.I)).first.click()
    reason_input = page.locator('input[name="reason"], textarea[name="reason"], input[placeholder*="reason" i]').first
    expect(reason_input).to_be_visible(timeout=5000)
    reason_input.fill("x" * 257)
    with page.expect_response(lambda r: "/ban" in r.url) as r_ban:
        page.get_by_role("button", name=re.compile(r"(confirm|ban user|onayla)", re.I)).last.click()
    assert r_ban.value.status == 422
    expect(
        page.get_by_text(re.compile(r"(256|reason|validation|too long|invalid|hata)", re.I)).first
    ).to_be_visible(timeout=5000)


def test_t2_f17_04_iam_overview_disables_bootstrap_when_already_bootstrapped(
    server: WadmServer, wadm_admin: WadmClient, superadmin_client: KorganClient, page: Page
) -> None:
    _inject_wadm_session(page, server, wadm_admin)
    page.get_by_text(re.compile(r"(IAM Overview|Identity & Access)", re.I)).first.click()
    boot_btn = page.get_by_role("button", name=re.compile(r"bootstrap", re.I)).first
    expect(boot_btn).to_be_visible(timeout=5000)
    expect(boot_btn).to_be_disabled()


def test_t2_f17_05_web_dist_assets_serve_valid_mime_types_not_index_html(server: WadmServer) -> None:
    index_resp = httpx.get(f"{server.base_url}/", timeout=5.0)
    assert index_resp.status_code == 200
    assert "text/html" in index_resp.headers.get("content-type", "")
    m = re.search(r'src="(/assets/[^"]+\.js)"', index_resp.text)
    assert m is not None, f"Could not find bundled JS asset in index.html:\n{index_resp.text[:500]}"
    js_path = m.group(1)
    js_resp = httpx.get(f"{server.base_url}{js_path}", timeout=5.0)
    assert js_resp.status_code == 200
    ctype = js_resp.headers.get("content-type", "").lower()
    assert "javascript" in ctype or "ecmascript" in ctype, f"Unexpected MIME type for {js_path}: {ctype}"
    assert "<!doctype html" not in js_resp.text[:200].lower()
