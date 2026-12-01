"""Tier 1 Feature Coverage: F11 (Korgan Admin & Ops/Docs), F12 (WADM CORS/Auth/Extensions), F13 (Rust Suite)."""

from __future__ import annotations

import subprocess

import httpx
import pytest

from conftest import unique_email
from lib.client import KorganClient, WadmClient, register_verify_and_login
from lib.server import DEFAULT_PORT, REPO_ROOT, WadmServer

pytestmark = pytest.mark.tier1


# ---------------------------------------------------------------------------
# F11: Korgan Admin (3) & Ops/Discovery/Docs (8) Routes (9 cases)
# ---------------------------------------------------------------------------


def test_t1_f11_01_admin_list_users_paginated(
    server: WadmServer, superadmin_client: KorganClient
) -> None:
    target, _ = register_verify_and_login(server, email=unique_email("admview"), password="AdmView!2026")
    target.close()

    resp = superadmin_client.request("GET", "/api/v1/admin/users", params={"page": 1, "per_page": 20})
    assert resp.status_code == 200
    body = resp.json()
    assert body["page"] == 1
    assert body["per_page"] == 20
    assert body["total"] >= 1
    assert body["total_pages"] >= 1
    assert isinstance(body["items"], list) and len(body["items"]) >= 1


def test_t1_f11_02_admin_ban_user_suspends_and_revokes_sessions(
    server: WadmServer, superadmin_client: KorganClient
) -> None:
    victim, data = register_verify_and_login(server, email=unique_email("victimban"), password="VictimBan!2026")
    victim_id = data["register"]["user_id"]
    try:
        ban = superadmin_client.request(
            "POST",
            f"/api/v1/admin/users/{victim_id}/ban",
            json={"reason": "E2E automated suspension test"},
        )
        assert ban.status_code == 200
        b = ban.json()
        assert b["id"] == victim_id
        assert b["status"] == "suspended"
        assert b["banned"] is True

        # Active victim session must be rejected immediately
        me = victim.request("GET", "/api/v1/users/me")
        assert me.status_code in (401, 403)
    finally:
        victim.close()


def test_t1_f11_03_admin_unban_user_restores_active(
    server: WadmServer, superadmin_client: KorganClient
) -> None:
    email = unique_email("victimunban")
    pwd = "VictimUnban!2026"
    victim, data = register_verify_and_login(server, email=email, password=pwd)
    victim_id = data["register"]["user_id"]
    try:
        assert superadmin_client.request("POST", f"/api/v1/admin/users/{victim_id}/ban", json={}).status_code == 200
        unban = superadmin_client.request("POST", f"/api/v1/admin/users/{victim_id}/unban")
        assert unban.status_code == 200
        u = unban.json()
        assert u["id"] == victim_id
        assert u["status"] == "active"
        assert u["unbanned"] is True

        assert victim.login(email=email, password=pwd).status_code == 200
    finally:
        victim.close()


def test_t1_f11_04_health_and_health_live(server: WadmServer) -> None:
    for path in ("/health", "/health/live"):
        r = httpx.get(f"{server.base_url}{path}", timeout=5.0)
        assert r.status_code == 200
        assert r.json() == {"status": "ok"}


def test_t1_f11_05_health_ready(server: WadmServer) -> None:
    r = httpx.get(f"{server.base_url}/health/ready", timeout=5.0)
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_t1_f11_06_metrics_prometheus_format(server: WadmServer) -> None:
    r = httpx.get(f"{server.base_url}/metrics", timeout=5.0)
    assert r.status_code == 200
    assert "text/plain" in r.headers.get("content-type", "")
    assert "version=0.0.4" in r.headers.get("content-type", "")


def test_t1_f11_07_jwks_endpoint(server: WadmServer) -> None:
    r = httpx.get(f"{server.base_url}/.well-known/jwks.json", timeout=5.0)
    assert r.status_code == 200
    keys = r.json()["keys"]
    assert len(keys) >= 1 and keys[0]["alg"] == "EdDSA"


def test_t1_f11_08_openapi_endpoints(server: WadmServer) -> None:
    for path in ("/openapi.json", "/api-docs/openapi.json"):
        r = httpx.get(f"{server.base_url}{path}", timeout=5.0)
        assert r.status_code == 200
        spec = r.json()
        assert str(spec.get("openapi", "")).startswith("3.")
        paths = spec.get("paths", {})
        assert "/api/v1/auth/login" in paths
        assert "/api/v1/admin/users" in paths


def test_t1_f11_09_docs_scalar_html(server: WadmServer) -> None:
    r = httpx.get(f"{server.base_url}/docs", timeout=5.0)
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
    assert "scalar" in r.text.lower() or "openapi" in r.text.lower()


# ---------------------------------------------------------------------------
# F12: WADM CORS, Auth Middleware & /api/korgan/* + CLI Extensions (7 cases)
# ---------------------------------------------------------------------------


def test_t1_f12_01_wadm_native_health_and_auth_status_non_regression(server: WadmServer) -> None:
    h = httpx.get(f"{server.base_url}/api/health", timeout=5.0)
    assert h.status_code == 200 and h.json() == {"status": "ok"}
    st = httpx.get(f"{server.base_url}/api/auth/status", timeout=5.0)
    assert st.status_code == 200 and "setup_required" in st.json()


def test_t1_f12_02_korgan_status_endpoint(wadm_admin: WadmClient) -> None:
    r = wadm_admin.request("GET", "/api/korgan/status")
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body, dict) and len(body) > 0


@pytest.mark.lifecycle
def test_t1_f12_03_korgan_bootstrap_creates_superadmin_on_fresh_server(
    fresh_isolated_server: WadmServer,
) -> None:
    wadm = WadmClient(fresh_isolated_server.base_url)
    try:
        wadm.ensure_admin_session()
        email = unique_email("bootadmin")
        pwd = "BootAdmin!2026Strong"
        boot = wadm.bootstrap_korgan_superadmin(email=email, password=pwd, username="boot_super")
        assert boot.status_code in (200, 201), f"Bootstrap failed: {boot.status_code} {boot.text}"

        k = KorganClient(fresh_isolated_server.base_url)
        try:
            assert k.login(email=email, password=pwd).status_code == 200
            assert k.request("GET", "/api/v1/admin/users").status_code == 200
        finally:
            k.close()
    finally:
        wadm.close()


def test_t1_f12_04_korgan_audit_verify_endpoint(wadm_admin: WadmClient) -> None:
    r = wadm_admin.request("POST", "/api/korgan/audit/verify")
    assert r.status_code == 200
    assert r.json().get("valid") is True


def test_t1_f12_05_korgan_audit_logs_endpoint(wadm_admin: WadmClient) -> None:
    r = wadm_admin.request("GET", "/api/korgan/audit-logs", params={"page": 1, "per_page": 20})
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body, (dict, list))


def test_t1_f12_06_korgan_unlock_user_endpoint(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    email = unique_email("lockme")
    pwd = "LockMeCorrect!2026"
    c, data = register_verify_and_login(server, email=email, password=pwd)
    user_id = data["register"]["user_id"]
    c.logout()
    try:
        for _ in range(5):
            r = c.login(email=email, password="WrongPassword!999", store_tokens=False)
            assert r.status_code in (401, 403, 429)

        # Locked account rejects even correct password
        locked_attempt = c.login(email=email, password=pwd, store_tokens=False)
        assert locked_attempt.status_code in (401, 403), (
            f"Expected locked rejection, got {locked_attempt.status_code}: {locked_attempt.text}"
        )

        unlock = wadm_admin.request("POST", f"/api/korgan/users/{user_id}/unlock")
        assert unlock.status_code == 200, f"Unlock failed: {unlock.status_code} {unlock.text}"

        recovered = c.login(email=email, password=pwd)
        assert recovered.status_code == 200
    finally:
        c.close()


def test_t1_f12_07_cors_preflight_allows_patch_put_and_korgan_headers(server: WadmServer) -> None:
    r = httpx.options(
        f"{server.base_url}/api/v1/users/me",
        headers={
            "Origin": server.base_url,
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "X-Client-Type,X-Csrf-Token,X-Device-Name,X-Request-Id",
        },
        timeout=5.0,
    )
    assert r.status_code in (200, 204)
    methods = r.headers.get("access-control-allow-methods", "").upper()
    assert "PATCH" in methods and "PUT" in methods
    allow_hdrs = r.headers.get("access-control-allow-headers", "").lower()
    for hdr in ("x-client-type", "x-device-name", "x-request-id"):
        assert hdr in allow_hdrs, f"Missing {hdr} in {allow_hdrs!r}"


# ---------------------------------------------------------------------------
# F13: Backend Rust Integration Test Suite (5 cases)
# ---------------------------------------------------------------------------


@pytest.mark.rust_suite
def test_t1_f13_01_cargo_test_workspace_compiles() -> None:
    proc = subprocess.run(
        ["cargo", "test", "--workspace", "--no-run"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"cargo test --workspace --no-run failed:\n{proc.stderr[-2000:]}"


@pytest.mark.rust_suite
def test_t1_f13_02_cargo_test_korgan_integration_tests() -> None:
    proc = subprocess.run(
        ["cargo", "test", "--test", "korgan_*"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"cargo test --test korgan_* failed:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"


@pytest.mark.rust_suite
def test_t1_f13_03_cargo_test_korgan_crate_lib() -> None:
    proc = subprocess.run(
        ["cargo", "test", "-p", "korgan", "--lib"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"cargo test -p korgan --lib failed:\n{proc.stderr[-1500:]}"


@pytest.mark.rust_suite
def test_t1_f13_04_cargo_test_wadm_bin_non_regression() -> None:
    proc = subprocess.run(
        ["cargo", "test", "--bin", "wadm"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"cargo test --bin wadm failed:\n{proc.stderr[-1500:]}"


@pytest.mark.rust_suite
def test_t1_f13_05_cargo_clippy_workspace_clean() -> None:
    proc = subprocess.run(
        ["cargo", "clippy", "--workspace", "--all-targets"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"cargo clippy failed:\n{proc.stderr[-2000:]}"
