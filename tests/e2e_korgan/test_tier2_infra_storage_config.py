"""Tier 2 Boundary & Negative Cases: F1 (CLI/Env), F2 (Storage/CITEXT), F3 (JWT/Config), F4 (Workers/HIBP), F5 (Bridge/CSRF)."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

from conftest import unique_email, unique_username
from lib.assertions import (
    assert_problem_details,
    forge_alg_none_jwt,
    forge_eddsa_jwt,
    forge_hs256_jwt,
)
from lib.client import KorganClient, WadmClient, register_verify_and_login
from lib.mock_servers import MockHibpServer
from lib.server import DEFAULT_PORT, WadmServer, resolve_wadm_binary

pytestmark = pytest.mark.tier2


# ---------------------------------------------------------------------------
# F1: Workspace & CLI Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f1_01_unknown_flag_and_unknown_subcommand_exit_nonzero() -> None:
    binary = resolve_wadm_binary()
    p1 = subprocess.run([str(binary), "--unknown-flag-e2e"], capture_output=True, text=True, timeout=10)
    assert p1.returncode != 0
    assert "panicked at" not in p1.stderr.lower()

    p2 = subprocess.run([str(binary), "korgan", "unknown-subcmd-e2e"], capture_output=True, text=True, timeout=10)
    assert p2.returncode != 0
    assert "panicked at" not in p2.stderr.lower()


def test_t2_f1_02_cli_bootstrap_rejects_invalid_email_or_short_password() -> None:
    binary = resolve_wadm_binary()
    with tempfile.TemporaryDirectory(prefix="wadm_cli_bva_") as tmp:
        env = os.environ.copy()
        env["WADM_DATA_DIR"] = tmp
        p_bad_email = subprocess.run(
            [str(binary), "korgan", "bootstrap", "--email", "not-an-email", "--password", "StrongPassword!123"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_bad_email.returncode != 0

        p_short_pwd = subprocess.run(
            [str(binary), "korgan", "bootstrap", "--email", "admin@example.com", "--password", "short7!"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_short_pwd.returncode != 0


def test_t2_f1_03_cli_unlock_unknown_user_exits_nonzero() -> None:
    binary = resolve_wadm_binary()
    with tempfile.TemporaryDirectory(prefix="wadm_cli_unlock_") as tmp:
        env = os.environ.copy()
        env["WADM_DATA_DIR"] = tmp
        proc = subprocess.run(
            [str(binary), "korgan", "user", "unlock", "--email", "nobody@example.com"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode != 0


def test_t2_f1_04_nested_data_dir_autocreates_and_unwritable_fails_cleanly() -> None:
    binary = resolve_wadm_binary()
    with tempfile.TemporaryDirectory(prefix="wadm_nested_") as tmp:
        nested = Path(tmp) / "a" / "b" / "c"
        assert not nested.exists()
        env_ok = os.environ.copy()
        env_ok["WADM_DATA_DIR"] = str(nested)
        proc_ok = subprocess.run(
            [str(binary), "korgan", "bootstrap", "--email", "nested@example.com", "--password", "NestedDir!2026"],
            env=env_ok,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc_ok.returncode == 0, f"Nested WADM_DATA_DIR creation failed: {proc_ok.stderr}"
        assert nested.is_dir()

        env_bad = os.environ.copy()
        env_bad["WADM_DATA_DIR"] = "/proc/invalid_wadm_dir/cannot_create"
        proc_bad = subprocess.run(
            [str(binary), "korgan", "audit", "verify"],
            env=env_bad,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert proc_bad.returncode != 0
        assert "panicked at" not in proc_bad.stderr.lower()


def test_t2_f1_05_production_mode_fails_closed_without_ws_secret_or_metrics_addr() -> None:
    binary = resolve_wadm_binary()
    with tempfile.TemporaryDirectory(prefix="wadm_prod_fail_") as tmp:
        env = os.environ.copy()
        env["WADM_DATA_DIR"] = tmp
        env["KORGAN__SERVER__ENVIRONMENT"] = "production"
        env["KORGAN__SERVER__PUBLIC_BASE_URL"] = "https://auth.example.com"
        env["KORGAN__AUTH__ISSUER"] = "https://auth.example.com"
        env.pop("KORGAN__AUTH__WS_GATEWAY_SECRET", None)
        env.pop("KORGAN__SERVER__METRICS_ADDR", None)
        proc = subprocess.run(
            [str(binary)],
            cwd=tmp,
            env=env,
            capture_output=True,
            text=True,
            timeout=8,
        )
        assert proc.returncode != 0, "Production server started without required security settings!"


# ---------------------------------------------------------------------------
# F2: Storage & Audit Chain Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f2_01_audit_chain_valid_under_concurrent_mixed_writes(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    def _mixed(i: int) -> None:
        c = KorganClient(server.base_url)
        try:
            email = unique_email(f"mix{i}")
            c.register(email=email, password="MixedWrite!2026")
            c.login(email=email, password="WrongPassword!99", store_tokens=False)
        finally:
            c.close()

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_mixed, range(10)))

    time.sleep(0.6)
    res = wadm_admin.request("POST", "/api/korgan/audit/verify")
    assert res.status_code == 200 and res.json().get("valid") is True


def test_t2_f2_02_repeated_audit_verify_idempotent(wadm_admin: WadmClient) -> None:
    r1 = wadm_admin.request("POST", "/api/korgan/audit/verify")
    r2 = wadm_admin.request("POST", "/api/korgan/audit/verify")
    assert r1.status_code == 200 and r1.json().get("valid") is True
    assert r2.status_code == 200 and r2.json().get("valid") is True


def test_t2_f2_03_citext_case_insensitive_email_conflict_409(server: WadmServer) -> None:
    local = f"MixCase_{unique_username('e')}"
    c = KorganClient(server.base_url)
    try:
        r1 = c.register(email=f"{local.lower()}@example.com", password="CitextPass!2026")
        assert r1.status_code == 201
        r2 = c.register(email=f"{local.upper()}@EXAMPLE.COM", password="CitextPass!2026")
        assert_problem_details(r2, expected_status=409, expected_code="RESOURCE_CONFLICT")
    finally:
        c.close()


def test_t2_f2_04_duplicate_username_conflict_409(server: WadmServer) -> None:
    uname = unique_username("dup")
    c = KorganClient(server.base_url)
    try:
        r1 = c.register(email=unique_email("d1"), password="DupUser!2026", username=uname)
        assert r1.status_code == 201
        r2 = c.register(email=unique_email("d2"), password="DupUser!2026", username=uname)
        assert_problem_details(r2, expected_status=409, expected_code="RESOURCE_CONFLICT")
    finally:
        c.close()


def test_t2_f2_05_immediate_access_jwt_revocation_on_logout(server: WadmServer) -> None:
    client, data = register_verify_and_login(server, email=unique_email("immrev"), password="ImmRevoke!2026")
    stolen_jwt = data["login"]["access_token"]
    try:
        assert client.logout().status_code == 204
        r = httpx.get(
            f"{server.base_url}/api/v1/users/me",
            headers={"Authorization": f"Bearer {stolen_jwt}", "X-Client-Type": "cli"},
            timeout=5.0,
        )
        assert_problem_details(r, expected_status=401)
    finally:
        client.close()


# ---------------------------------------------------------------------------
# F3: Config & Key Bootstrap Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f3_01_reject_jwt_signed_with_unknown_ed25519_key(server: WadmServer) -> None:
    forged = forge_eddsa_jwt(
        {"sub": "0192a8f0-7c1b-7000-8000-1a2b3c4d5e6f", "iss": server.base_url, "aud": "korgan", "exp": int(time.time()) + 600}
    )
    r = httpx.get(
        f"{server.base_url}/api/v1/users/me",
        headers={"Authorization": f"Bearer {forged}", "X-Client-Type": "cli"},
        timeout=5.0,
    )
    assert_problem_details(r, expected_status=401, expected_code="AUTH_TOKEN_INVALID")


def test_t2_f3_02_reject_hs256_and_alg_none_jwts(server: WadmServer) -> None:
    claims = {"sub": "0192a8f0-7c1b-7000-8000-1a2b3c4d5e6f", "iss": server.base_url, "aud": "korgan", "exp": int(time.time()) + 600}
    for tok in (forge_hs256_jwt(claims), forge_alg_none_jwt(claims)):
        r = httpx.get(
            f"{server.base_url}/api/v1/users/me",
            headers={"Authorization": f"Bearer {tok}", "X-Client-Type": "cli"},
            timeout=5.0,
        )
        assert_problem_details(r, expected_status=401, expected_code="AUTH_TOKEN_INVALID")


def test_t2_f3_03_reject_wrong_issuer_or_audience_jwt(server: WadmServer) -> None:
    forged = forge_eddsa_jwt(
        {"sub": "0192a8f0-7c1b-7000-8000-1a2b3c4d5e6f", "iss": "https://evil.example", "aud": "wrong-aud", "exp": int(time.time()) + 600}
    )
    r = httpx.get(
        f"{server.base_url}/api/v1/users/me",
        headers={"Authorization": f"Bearer {forged}", "X-Client-Type": "cli"},
        timeout=5.0,
    )
    assert_problem_details(r, expected_status=401, expected_code="AUTH_TOKEN_INVALID")


def test_t2_f3_04_unprefixed_cookie_ignored_401(server: WadmServer) -> None:
    _, data = register_verify_and_login(server, email=unique_email("unpref"), password="Unprefixed!2026")
    tok = data["login"]["access_token"]
    r = httpx.get(
        f"{server.base_url}/api/v1/users/me",
        headers={"Cookie": f"access_token={tok}", "X-Client-Type": "web"},
        timeout=5.0,
    )
    assert_problem_details(r, expected_status=401, expected_code="AUTH_UNAUTHENTICATED")


@pytest.mark.lifecycle
def test_t2_f3_06_self_registration_can_be_closed(server: WadmServer) -> None:
    if server.external:
        pytest.skip("Registration gate override requires self-managed mode")

    payload = {"email": unique_email("closed"), "password": "ClosedReg!2026", "username": "closedreg"}
    with server.swap_isolated(port=DEFAULT_PORT, extra_env={"WADM_ALLOW_REGISTRATION": "0"}) as closed:
        status = httpx.get(f"{closed.base_url}/api/v1/auth/registration-status", timeout=5.0)
        assert status.status_code == 200
        assert status.json() == {"registration_open": False}

        r = httpx.post(f"{closed.base_url}/api/v1/auth/register", json=payload, timeout=5.0)
        assert_problem_details(r, expected_status=403, expected_code="AUTH_FORBIDDEN")
        assert "disabled" in r.json()["detail"]

    with server.swap_isolated(port=DEFAULT_PORT) as opened:
        status = httpx.get(f"{opened.base_url}/api/v1/auth/registration-status", timeout=5.0)
        assert status.json() == {"registration_open": True}
        r = httpx.post(f"{opened.base_url}/api/v1/auth/register", json=payload, timeout=5.0)
        assert r.status_code == 201, r.text


@pytest.mark.lifecycle
def test_t2_f3_05_token_delivery_mode_header_only_and_cookie_only(server: WadmServer) -> None:
    if server.external:
        pytest.skip("Delivery mode config override requires self-managed mode")

    with server.swap_isolated(
        port=DEFAULT_PORT,
        extra_env={"KORGAN__AUTH__TOKEN_DELIVERY_MODE": "header_only"},
    ) as hdr_srv:
        c, data = register_verify_and_login(hdr_srv, email=unique_email("hdronly"), password="HeaderOnly!2026")
        tok = data["login"]["access_token"]
        c.close()
        # Sending cookie in header_only mode must be rejected (401)
        r = httpx.get(
            f"{hdr_srv.base_url}/api/v1/users/me",
            headers={"Cookie": f"__Host-access_token={tok}", "X-Client-Type": "web"},
            timeout=5.0,
        )
        assert_problem_details(r, expected_status=401)

    with server.swap_isolated(
        port=DEFAULT_PORT,
        extra_env={"KORGAN__AUTH__TOKEN_DELIVERY_MODE": "cookie_only"},
    ) as cookie_srv:
        c_web = KorganClient(cookie_srv.base_url, client_type="web", origin=cookie_srv.base_url)
        try:
            email = unique_email("ckonly")
            assert c_web.register(email=email, password="CookieOnly!2026").status_code == 201
            tok = cookie_srv.wait_for_email_token(recipient=email, kind="verify")
            assert c_web.verify_email(tok).status_code == 200
            l_resp = c_web.login(email=email, password="CookieOnly!2026")
            assert l_resp.status_code == 200
            assert "access_token" not in l_resp.json()
            access_cookie = c_web.cookies["__Host-access_token"]
        finally:
            c_web.close()
        # Sending Bearer in cookie_only mode must be rejected (401)
        r = httpx.get(
            f"{cookie_srv.base_url}/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_cookie}", "X-Client-Type": "cli"},
            timeout=5.0,
        )
        assert_problem_details(r, expected_status=401)


# ---------------------------------------------------------------------------
# F4: Worker & Shutdown Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f4_01_forgot_password_unknown_email_anti_enumeration_200(server: WadmServer) -> None:
    unknown = unique_email("ghost")
    logs_before = len(server.get_logs()) if not server.external else 0
    r = httpx.post(f"{server.base_url}/api/v1/password/forgot", json={"email": unknown}, timeout=5.0)
    assert r.status_code == 200
    assert "message" in r.json()
    if not server.external:
        time.sleep(0.3)
        delta = server.get_logs()[logs_before:]
        assert unknown not in delta


def test_t2_f4_02_invalid_or_expired_verification_token_rejected(server: WadmServer) -> None:
    r = httpx.post(
        f"{server.base_url}/api/v1/auth/verify-email",
        json={"token": "nonexistent_expired_token_0000"},
        timeout=5.0,
    )
    assert_problem_details(r, expected_status=401)


@pytest.mark.lifecycle
def test_t2_f4_03_shutdown_after_burst_leaves_audit_chain_valid(
    fresh_isolated_server: WadmServer,
) -> None:
    c = KorganClient(fresh_isolated_server.base_url)
    for i in range(5):
        c.register(email=unique_email(f"burst{i}"), password="BurstShutdown!2026")
    c.close()

    fresh_isolated_server.restart()

    wadm = WadmClient(fresh_isolated_server.base_url)
    try:
        wadm.ensure_admin_session()
        ver = wadm.request("POST", "/api/korgan/audit/verify")
        assert ver.status_code == 200 and ver.json().get("valid") is True
    finally:
        wadm.close()


@pytest.mark.lifecycle
def test_t2_f4_04_worker_survives_mail_failure_and_processes_next(server: WadmServer) -> None:
    if server.external:
        pytest.skip("SMTP failure simulation requires self-managed mode")
    # Point SMTP to an unbound closed port so mail delivery fails, then confirm API + audit worker keep operating
    with server.swap_isolated(
        port=DEFAULT_PORT,
        extra_env={
            "KORGAN__MAIL__PROVIDER": "smtp",
            "KORGAN__MAIL__SMTP__HOST": "127.0.0.1",
            "KORGAN__MAIL__SMTP__PORT": "19999",
        },
    ) as smtp_fail_srv:
        r1 = httpx.post(
            f"{smtp_fail_srv.base_url}/api/v1/auth/register",
            json={"email": unique_email("smtpfail1"), "password": "SmtpFail!2026"},
            timeout=5.0,
        )
        r2 = httpx.post(
            f"{smtp_fail_srv.base_url}/api/v1/auth/register",
            json={"email": unique_email("smtpfail2"), "password": "SmtpFail!2026"},
            timeout=5.0,
        )
        assert r1.status_code == 201 and r2.status_code == 201
        assert httpx.get(f"{smtp_fail_srv.base_url}/health/ready", timeout=5.0).status_code == 200


@pytest.mark.lifecycle
def test_t2_f4_05_hibp_breached_password_and_fail_closed_503(server: WadmServer) -> None:
    if server.external:
        pytest.skip("HIBP mock test requires self-managed mode")
    breached_pwd = "P@ssw0rdBreached123!"
    hibp = MockHibpServer(breached_passwords={breached_pwd})
    hibp_url = hibp.start()
    try:
        with server.swap_isolated(
            port=DEFAULT_PORT,
            extra_env={
                "KORGAN__HIBP__ENABLED": "true",
                "KORGAN__HIBP__API_URL": hibp_url,
                "KORGAN__HIBP__FAIL_OPEN": "false",
            },
        ) as hibp_srv:
            r_bad = httpx.post(
                f"{hibp_srv.base_url}/api/v1/auth/register",
                json={"email": unique_email("hibpbad"), "password": breached_pwd},
                timeout=5.0,
            )
            assert_problem_details(r_bad, expected_status=422, expected_code="VALIDATION_FAILED", expected_field="password")

            hibp.force_status = 503
            r_down = httpx.post(
                f"{hibp_srv.base_url}/api/v1/auth/register",
                json={"email": unique_email("hibpdown"), "password": "UniqueNonBreached!2026"},
                timeout=5.0,
            )
            assert r_down.status_code != 201
            assert r_down.status_code in (500, 503), (
                f"Expected fail-closed 500/503 when HIBP returns 503, got {r_down.status_code}: {r_down.text}"
            )
            assert "application/problem+json" in r_down.headers.get("content-type", "")
    finally:
        hibp.stop()


# ---------------------------------------------------------------------------
# F5: Bridge, Channel & CSRF Origin Boundaries (5 cases)
# ---------------------------------------------------------------------------


def test_t2_f5_01_hybrid_cookie_plus_bearer_rejected_401(server: WadmServer) -> None:
    _, data = register_verify_and_login(server, email=unique_email("hybrid"), password="HybridAuth!2026")
    tok = data["login"]["access_token"]
    r = httpx.get(
        f"{server.base_url}/api/v1/users/me",
        headers={
            "Authorization": f"Bearer {tok}",
            "Cookie": f"__Host-access_token={tok}",
        },
        timeout=5.0,
    )
    assert_problem_details(r, expected_status=401, expected_code="AUTH_UNAUTHENTICATED")


def test_t2_f5_02_web_logout_with_body_token_rejected_422(server: WadmServer) -> None:
    email = unique_email("webbody")
    pwd = "WebBodyLogout!2026"
    c_cli, _ = register_verify_and_login(server, email=email, password=pwd)
    c_cli.close()

    c_web = KorganClient(server.base_url, client_type="web", origin=server.base_url)
    try:
        assert c_web.login(email=email, password=pwd).status_code == 200
        # Web client attempting to send refresh_token in JSON body -> 422
        r = c_web.request("POST", "/api/v1/auth/logout", json={"refresh_token": "some-body-token"})
        assert_problem_details(r, expected_status=422, expected_code="VALIDATION_FAILED")
    finally:
        c_web.close()


def test_t2_f5_03_cli_logout_with_cookie_rejected_403(server: WadmServer) -> None:
    email = unique_email("clicookie")
    pwd = "CliCookieLogout!2026"
    c_cli, data = register_verify_and_login(server, email=email, password=pwd, client_type="cli")
    try:
        r = c_cli.request(
            "POST",
            "/api/v1/auth/logout",
            json={},
            headers={"Cookie": f"__Host-access_token={data['login']['access_token']}"},
        )
        # Hybrid Cookie+Bearer hits 401 before handler, or cookie-only with X-Client-Type: cli hits 403
        assert r.status_code in (401, 403)
        # Pure cookie + X-Client-Type: cli (without Authorization header) -> 403 AUTH_FORBIDDEN
        r2 = httpx.post(
            f"{server.base_url}/api/v1/auth/logout",
            json={},
            headers={
                "X-Client-Type": "cli",
                "Origin": server.base_url,
                "Cookie": f"__Host-access_token={data['login']['access_token']}",
            },
            timeout=5.0,
        )
        assert_problem_details(r2, expected_status=403, expected_code="AUTH_FORBIDDEN")
    finally:
        c_cli.close()


def test_t2_f5_04_csrf_origin_middleware_enforcement(server: WadmServer) -> None:
    email = unique_email("csrf")
    pwd = "CsrfCheck!2026"
    c_cli, _ = register_verify_and_login(server, email=email, password=pwd)
    c_cli.close()

    c_web = KorganClient(server.base_url, client_type="web", origin=server.base_url)
    try:
        assert c_web.login(email=email, password=pwd).status_code == 200
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in c_web.cookies.items())

        # 1. Disallowed Origin -> 403
        r_evil = httpx.patch(
            f"{server.base_url}/api/v1/users/me",
            json={"username": "evil_attempt"},
            headers={"Origin": "https://evil.example", "Cookie": cookie_hdr, "X-Client-Type": "web"},
            timeout=5.0,
        )
        assert_problem_details(r_evil, expected_status=403, expected_code="AUTH_FORBIDDEN")

        # 2. Cookie present + missing Origin -> 403
        r_missing = httpx.patch(
            f"{server.base_url}/api/v1/users/me",
            json={"username": "missing_origin"},
            headers={"Cookie": cookie_hdr, "X-Client-Type": "web"},
            timeout=5.0,
        )
        assert_problem_details(r_missing, expected_status=403, expected_code="AUTH_FORBIDDEN")

        # 3. Origin: null -> 403
        r_null = httpx.post(
            f"{server.base_url}/api/v1/auth/login",
            json={"email": email, "password": pwd},
            headers={"Origin": "null", "X-Client-Type": "web"},
            timeout=5.0,
        )
        assert_problem_details(r_null, expected_status=403, expected_code="AUTH_FORBIDDEN")
    finally:
        c_web.close()


def test_t2_f5_05_body_limit_413_media_type_415_malformed_400(server: WadmServer) -> None:
    # 1. > 1 MiB body -> 413
    oversized = b'{"email":"a@b.com","password":"' + (b"x" * (1024 * 1024 + 512)) + b'"}'
    r_413 = httpx.post(
        f"{server.base_url}/api/v1/auth/register",
        content=oversized,
        headers={"Content-Type": "application/json"},
        timeout=10.0,
    )
    assert_problem_details(r_413, expected_status=413, expected_code="PAYLOAD_TOO_LARGE")

    # 2. Wrong Content-Type -> 415
    r_415 = httpx.post(
        f"{server.base_url}/api/v1/auth/login",
        content="plain text",
        headers={"Content-Type": "text/plain"},
        timeout=5.0,
    )
    assert_problem_details(r_415, expected_status=415, expected_code="UNSUPPORTED_MEDIA_TYPE")

    # 3. Malformed JSON -> 400
    r_400 = httpx.post(
        f"{server.base_url}/api/v1/auth/login",
        content="{not_valid_json",
        headers={"Content-Type": "application/json"},
        timeout=5.0,
    )
    assert_problem_details(r_400, expected_status=400, expected_code="REQUEST_MALFORMED")
