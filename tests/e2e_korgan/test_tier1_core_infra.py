"""Tier 1 Feature Coverage: F1 (Workspace/CLI), F2 (SQLite/Memory), F3 (Config/Keys), F4 (Workers), F5 (Bridge)."""

from __future__ import annotations

import json
import re
import signal
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from conftest import unique_email, unique_username
from lib.assertions import (
    assert_problem_details,
    assert_ratelimit_headers,
    assert_security_headers,
    assert_uuid,
    verify_jwt_with_jwks,
)
from lib.client import KorganClient, WadmClient, parse_set_cookie_attrs, register_verify_and_login
from lib.server import DEFAULT_PORT, REPO_ROOT, WadmServer, resolve_wadm_binary

pytestmark = pytest.mark.tier1


# ---------------------------------------------------------------------------
# F1: Cargo Workspace & crates/korgan Integration (5 cases)
# ---------------------------------------------------------------------------


def test_t1_f1_01_cargo_workspace_metadata() -> None:
    proc = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"cargo metadata failed: {proc.stderr}"
    meta = json.loads(proc.stdout)
    pkg_names = {pkg["name"] for pkg in meta.get("packages", [])}
    assert "wadm" in pkg_names, f"Missing wadm in workspace packages: {pkg_names}"
    assert "korgan" in pkg_names, f"Missing korgan in workspace packages: {pkg_names}"


def test_t1_f1_02_wadm_version_cli() -> None:
    binary = resolve_wadm_binary()
    proc = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0, f"wadm --version failed: {proc.stderr}"
    assert re.search(r"wadm\s+\d+\.\d+\.\d+", proc.stdout), f"Unexpected version output: {proc.stdout!r}"


def test_t1_f1_03_wadm_help_lists_korgan() -> None:
    binary = resolve_wadm_binary()
    proc = subprocess.run([str(binary), "--help"], capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0, f"wadm --help failed: {proc.stderr}"
    combined = proc.stdout + proc.stderr
    assert "korgan" in combined.lower(), f"Expected 'korgan' subcommand in --help: {combined}"


def test_t1_f1_04_wadm_korgan_help_subcommands() -> None:
    binary = resolve_wadm_binary()
    proc = subprocess.run([str(binary), "korgan", "--help"], capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0, f"wadm korgan --help failed: {proc.stderr}"
    combined = (proc.stdout + proc.stderr).lower()
    assert "bootstrap" in combined
    assert "audit" in combined
    assert "unlock" in combined


@pytest.mark.lifecycle
def test_t1_f1_05_clean_startup_empty_data_dir(fresh_isolated_server: WadmServer) -> None:
    r1 = httpx.get(f"{fresh_isolated_server.base_url}/api/health", timeout=5.0)
    r2 = httpx.get(f"{fresh_isolated_server.base_url}/health/ready", timeout=5.0)
    assert r1.status_code == 200 and r1.json().get("status") == "ok"
    assert r2.status_code == 200 and r2.json().get("status") == "ok"


# ---------------------------------------------------------------------------
# F2: Embedded SQLite + In-Memory Port Adapters (5 cases)
# ---------------------------------------------------------------------------


@pytest.mark.lifecycle
def test_t1_f2_01_separate_wadm_and_korgan_sqlite_dbs(fresh_isolated_server: WadmServer) -> None:
    assert fresh_isolated_server.data_dir is not None
    client = KorganClient(fresh_isolated_server.base_url)
    try:
        resp = client.register(email=unique_email("f2db"), password="StrongPassword123!")
        assert resp.status_code == 201
    finally:
        client.close()

    db_files = {p.name for p in fresh_isolated_server.data_dir.rglob("*.db")}
    assert "wadm.db" in db_files, f"Expected wadm.db in {fresh_isolated_server.data_dir}, found {db_files}"
    assert "korgan.db" in db_files, f"Expected korgan.db in {fresh_isolated_server.data_dir}, found {db_files}"


@pytest.mark.lifecycle
def test_t1_f2_02_user_persists_across_restart(fresh_isolated_server: WadmServer) -> None:
    email = unique_email("persist")
    password = "PersistPassword!2026"
    client, _ = register_verify_and_login(
        fresh_isolated_server, email=email, password=password, username=unique_username("p")
    )
    client.close()

    fresh_isolated_server.restart()

    c2 = KorganClient(fresh_isolated_server.base_url)
    try:
        login_resp = c2.login(email=email, password=password)
        assert login_resp.status_code == 200
        me = c2.request("GET", "/api/v1/users/me")
        assert me.status_code == 200
        assert me.json()["email"] == email.lower()
    finally:
        c2.close()


@pytest.mark.lifecycle
def test_t1_f2_03_refresh_token_persists_across_restart(fresh_isolated_server: WadmServer) -> None:
    email = unique_email("refpersist")
    password = "RefreshPersist!2026"
    client, data = register_verify_and_login(fresh_isolated_server, email=email, password=password)
    old_refresh = data["login"]["refresh_token"]
    client.close()

    fresh_isolated_server.restart()

    c2 = KorganClient(fresh_isolated_server.base_url)
    try:
        ref_resp = c2.refresh(refresh_token=old_refresh)
        assert ref_resp.status_code == 200, f"Refresh after restart failed: {ref_resp.text}"
        assert ref_resp.json()["refresh_token"] != old_refresh
    finally:
        c2.close()


def test_t1_f2_04_concurrent_sqlite_writes_no_lock_errors(server: WadmServer) -> None:
    def _worker(idx: int) -> tuple[int, int]:
        with httpx.Client(base_url=server.base_url, timeout=15.0) as hc:
            r_reg = hc.post(
                "/api/v1/auth/register",
                json={"email": unique_email(f"conc{idx}"), "password": "ConcurrentUser!2026"},
                headers={"X-Client-Type": "cli"},
            )
            r_hlth = hc.get("/api/health")
            return r_reg.status_code, r_hlth.status_code

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(_worker, range(20)))

    for reg_status, hlth_status in results:
        assert reg_status == 201, f"Unexpected concurrent register status: {reg_status}"
        assert hlth_status == 200, f"Unexpected concurrent /api/health status: {hlth_status}"


def test_t1_f2_05_audit_chain_verify_after_activity(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    client, _ = register_verify_and_login(
        server, email=unique_email("audit"), password="AuditChain!2026"
    )
    client.logout()
    client.close()

    time.sleep(0.5)
    resp = wadm_admin.request("POST", "/api/korgan/audit/verify")
    assert resp.status_code == 200, f"/api/korgan/audit/verify failed: {resp.status_code} {resp.text}"
    body = resp.json()
    assert body.get("valid") is True, f"Audit chain invalid: {body}"
    assert body.get("verified_count", 0) >= 1


# ---------------------------------------------------------------------------
# F3: Dual-Backend Config & Auto Key Bootstrap (5 cases)
# ---------------------------------------------------------------------------


@pytest.mark.lifecycle
def test_t1_f3_01_auto_key_bootstrap_files_created(fresh_isolated_server: WadmServer) -> None:
    assert fresh_isolated_server.data_dir is not None
    files = [p.name for p in fresh_isolated_server.data_dir.rglob("*") if p.is_file()]
    assert any("ed25519" in f.lower() or "key" in f.lower() or "pem" in f.lower() for f in files), (
        f"Expected auto-generated Korgan key material in {fresh_isolated_server.data_dir}, found: {files}"
    )


def test_t1_f3_02_jwks_endpoint_valid_ed25519(server: WadmServer) -> None:
    resp = httpx.get(f"{server.base_url}/.well-known/jwks.json", timeout=5.0)
    assert resp.status_code == 200
    body = resp.json()
    keys = body.get("keys", [])
    assert len(keys) >= 1
    k0 = keys[0]
    assert k0["kty"] == "OKP"
    assert k0["crv"] == "Ed25519"
    assert k0["alg"] == "EdDSA"
    assert isinstance(k0.get("kid"), str) and len(k0["kid"]) > 0
    assert isinstance(k0.get("x"), str) and len(k0["x"]) > 20


@pytest.mark.lifecycle
def test_t1_f3_03_jwks_and_tokens_survive_restart(fresh_isolated_server: WadmServer) -> None:
    jwks_before = httpx.get(f"{fresh_isolated_server.base_url}/.well-known/jwks.json", timeout=5.0).json()
    client, data = register_verify_and_login(
        fresh_isolated_server, email=unique_email("jwks"), password="JwksRestart!2026"
    )
    access_tok = data["login"]["access_token"]
    verify_jwt_with_jwks(access_tok, jwks_before)
    client.close()

    fresh_isolated_server.restart()

    jwks_after = httpx.get(f"{fresh_isolated_server.base_url}/.well-known/jwks.json", timeout=5.0).json()
    assert jwks_after["keys"][0]["kid"] == jwks_before["keys"][0]["kid"]
    assert jwks_after["keys"][0]["x"] == jwks_before["keys"][0]["x"]

    me = httpx.get(
        f"{fresh_isolated_server.base_url}/api/v1/users/me",
        headers={"Authorization": f"Bearer {access_tok}", "X-Client-Type": "cli"},
        timeout=5.0,
    )
    assert me.status_code == 200


def test_t1_f3_04_korgan_status_reports_sqlite_backend(wadm_admin: WadmClient) -> None:
    resp = wadm_admin.request("GET", "/api/korgan/status")
    assert resp.status_code == 200, f"/api/korgan/status failed: {resp.status_code} {resp.text}"
    body = resp.json()
    serialized = json.dumps(body).lower()
    assert "sqlite" in serialized, f"Expected sqlite backend indicator in status: {body}"


@pytest.mark.lifecycle
def test_t1_f3_05_env_override_access_token_ttl(server: WadmServer) -> None:
    if server.external:
        pytest.skip("Env override test requires self-managed mode")
    with server.swap_isolated(
        port=DEFAULT_PORT,
        extra_env={"KORGAN__AUTH__ACCESS_TOKEN_TTL_SECS": "120"},
    ) as custom:
        client, data = register_verify_and_login(
            custom, email=unique_email("ttl"), password="TtlOverride!2026"
        )
        try:
            assert data["login"]["expires_in"] == 120
        finally:
            client.close()


# ---------------------------------------------------------------------------
# F4: Background Workers & Graceful Shutdown (5 cases)
# ---------------------------------------------------------------------------


def test_t1_f4_01_event_worker_dispatches_verification_email(server: WadmServer) -> None:
    email = unique_email("evverify")
    client = KorganClient(server.base_url)
    try:
        resp = client.register(email=email, password="EventWorker!2026")
        assert resp.status_code == 201
        tok = server.wait_for_email_token(recipient=email, kind="verify", timeout_secs=5.0)
        assert len(tok) >= 16
    finally:
        client.close()


def test_t1_f4_02_event_worker_dispatches_password_reset_email(server: WadmServer) -> None:
    email = unique_email("evreset")
    client, _ = register_verify_and_login(server, email=email, password="EventReset!2026")
    try:
        forgot = client.request("POST", "/api/v1/password/forgot", json={"email": email}, use_auth=False)
        assert forgot.status_code == 200
        rtok = server.wait_for_email_token(recipient=email, kind="reset", timeout_secs=5.0)
        assert len(rtok) >= 16
    finally:
        client.close()


def test_t1_f4_03_event_worker_drains_audit_outbox(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    email = unique_email("outbox")
    client, _ = register_verify_and_login(server, email=email, password="OutboxDrain!2026")
    client.close()

    deadline = time.monotonic() + 3.0
    logs_resp = None
    while time.monotonic() < deadline:
        r = wadm_admin.request("GET", "/api/korgan/audit-logs", params={"page": 1, "per_page": 20})
        if r.status_code == 200 and len(r.json().get("items", r.json().get("logs", []))) >= 1:
            logs_resp = r
            break
        time.sleep(0.2)
    assert logs_resp is not None and logs_resp.status_code == 200
    verify = wadm_admin.request("POST", "/api/korgan/audit/verify")
    assert verify.status_code == 200 and verify.json().get("valid") is True


@pytest.mark.lifecycle
def test_t1_f4_04_graceful_sigterm_shutdown(fresh_isolated_server: WadmServer) -> None:
    t0 = time.monotonic()
    exit_code = fresh_isolated_server.stop(sig=signal.SIGTERM, timeout_secs=5.0)
    elapsed = time.monotonic() - t0
    assert elapsed <= 5.5, f"SIGTERM shutdown took too long: {elapsed:.2f}s"
    assert exit_code in (0, -signal.SIGTERM, 143), f"Unexpected exit code on SIGTERM: {exit_code}"
    logs = fresh_isolated_server.get_logs()
    assert "panicked at" not in logs.lower(), f"Panic detected in logs during shutdown:\n{logs[-1000:]}"


def test_t1_f4_05_prometheus_metrics_exposed(server: WadmServer) -> None:
    resp = httpx.get(f"{server.base_url}/metrics", timeout=5.0)
    assert resp.status_code == 200
    assert "text/plain" in resp.headers.get("content-type", "")
    assert "korgan_" in resp.text, f"Expected korgan_* metrics in /metrics:\n{resp.text[:500]}"


# ---------------------------------------------------------------------------
# F5: Actix-Web <-> Axum In-Process Bridge (5 cases)
# ---------------------------------------------------------------------------


def test_t1_f5_01_request_id_echo_and_generation(server: WadmServer) -> None:
    custom_id = str(uuid.uuid4())
    r_echo = httpx.get(
        f"{server.base_url}/health/live",
        headers={"X-Request-Id": custom_id},
        timeout=5.0,
    )
    assert r_echo.status_code == 200
    assert r_echo.headers.get("x-request-id") == custom_id

    r_gen = httpx.get(f"{server.base_url}/api/v1/__missing_route__", timeout=5.0)
    assert r_gen.status_code == 404
    gen_id = r_gen.headers.get("x-request-id")
    assert gen_id is not None
    assert_uuid(gen_id, require_v7=True)


def test_t1_f5_02_web_login_sets_two_host_cookies_and_omits_body_tokens(server: WadmServer) -> None:
    email = unique_email("webcookies")
    password = "WebCookies!2026"
    c_cli, _ = register_verify_and_login(server, email=email, password=password)
    c_cli.close()

    c_web = KorganClient(server.base_url, client_type="web", origin=server.base_url)
    try:
        resp = c_web.login(email=email, password=password)
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" not in body
        assert "refresh_token" not in body
        assert body["token_type"] == "Bearer"

        set_cookies = resp.headers.get_list("set-cookie")
        parsed = {name: attrs for raw in set_cookies for name, _, attrs in [parse_set_cookie_attrs(raw)]}
        assert "__Host-access_token" in parsed
        assert "__Host-refresh_token" in parsed
        for cname in ("__Host-access_token", "__Host-refresh_token"):
            attrs = parsed[cname]
            assert attrs.get("httponly") is True
            assert attrs.get("secure") is True
            assert attrs.get("path") == "/"
            assert str(attrs.get("samesite", "")).lower() == "strict"
    finally:
        c_web.close()


def test_t1_f5_03_security_headers_preserved_across_bridge(server: WadmServer) -> None:
    resp = httpx.get(f"{server.base_url}/api/v1/users/me", timeout=5.0)
    assert resp.status_code == 401
    assert_security_headers(resp)
    assert "no-store" in resp.headers.get("cache-control", "").lower()


def test_t1_f5_04_ratelimit_headers_preserved_on_api_v1(server: WadmServer) -> None:
    resp = httpx.get(f"{server.base_url}/api/v1/users/me", timeout=5.0)
    assert resp.status_code == 401
    assert_ratelimit_headers(resp)


def test_t1_f5_05_unknown_api_v1_returns_rfc9457_404_not_spa_html(server: WadmServer) -> None:
    resp = httpx.get(f"{server.base_url}/api/v1/__nonexistent_endpoint__", timeout=5.0)
    assert_problem_details(resp, expected_status=404, expected_code="RESOURCE_NOT_FOUND")
    assert "<html" not in resp.text.lower()
