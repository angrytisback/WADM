"""Tier 2 Boundary & Negative Cases: F11 (Admin/Ops/BFLA), F12 (WADM Middleware/Extensions), F13 (Rust Checks)."""

from __future__ import annotations

import os
import subprocess
import uuid

import httpx
import pytest

from conftest import unique_email
from lib.assertions import assert_problem_details
from lib.client import KorganClient, WadmClient, register_verify_and_login
from lib.server import REPO_ROOT, WadmServer

pytestmark = pytest.mark.tier2


# ---------------------------------------------------------------------------
# F11: Admin & Ops/Discovery Boundaries (8 cases)
# ---------------------------------------------------------------------------


def test_t2_f11_01_non_admin_rejected_on_all_admin_routes_403(server: WadmServer) -> None:
    user, data = register_verify_and_login(server, email=unique_email("nonadm"), password="NonAdmin!2026")
    uid = data["register"]["user_id"]
    try:
        assert_problem_details(user.request("GET", "/api/v1/admin/users"), expected_status=403, expected_code="AUTH_FORBIDDEN")
        assert_problem_details(
            user.request("POST", f"/api/v1/admin/users/{uid}/ban", json={}),
            expected_status=403,
            expected_code="AUTH_FORBIDDEN",
        )
        assert_problem_details(
            user.request("POST", f"/api/v1/admin/users/{uid}/unban"),
            expected_status=403,
            expected_code="AUTH_FORBIDDEN",
        )
    finally:
        user.close()


def test_t2_f11_02_admin_users_pagination_bva(superadmin_client: KorganClient) -> None:
    assert_problem_details(
        superadmin_client.request("GET", "/api/v1/admin/users", params={"page": 0}),
        expected_status=422,
        expected_code="VALIDATION_FAILED",
    )
    assert_problem_details(
        superadmin_client.request("GET", "/api/v1/admin/users", params={"per_page": 0}),
        expected_status=422,
        expected_code="VALIDATION_FAILED",
    )
    assert_problem_details(
        superadmin_client.request("GET", "/api/v1/admin/users", params={"per_page": 101}),
        expected_status=422,
        expected_code="VALIDATION_FAILED",
    )
    assert superadmin_client.request("GET", "/api/v1/admin/users", params={"page": 1, "per_page": 1}).status_code == 200
    assert superadmin_client.request("GET", "/api/v1/admin/users", params={"page": 1, "per_page": 100}).status_code == 200


def test_t2_f11_03_admin_users_high_page_returns_empty_items(superadmin_client: KorganClient) -> None:
    r = superadmin_client.request("GET", "/api/v1/admin/users", params={"page": 9999, "per_page": 20})
    assert r.status_code == 200
    body = r.json()
    assert body["items"] == []
    assert body["total"] >= 1


def test_t2_f11_04_admin_ban_unban_not_found_and_malformed_uuid(superadmin_client: KorganClient) -> None:
    missing = str(uuid.uuid4())
    assert_problem_details(
        superadmin_client.request("POST", f"/api/v1/admin/users/{missing}/ban", json={}),
        expected_status=404,
        expected_code="RESOURCE_NOT_FOUND",
    )
    assert_problem_details(
        superadmin_client.request("POST", f"/api/v1/admin/users/{missing}/unban"),
        expected_status=404,
        expected_code="RESOURCE_NOT_FOUND",
    )
    r_bad = superadmin_client.request("POST", "/api/v1/admin/users/not-a-uuid/ban", json={})
    assert r_bad.status_code in (400, 422)


def test_t2_f11_05_admin_ban_reason_bva_256_vs_257(
    server: WadmServer, superadmin_client: KorganClient
) -> None:
    target, data = register_verify_and_login(server, email=unique_email("rsnbva"), password="ReasonBva!2026")
    uid = data["register"]["user_id"]
    target.close()

    r_257 = superadmin_client.request("POST", f"/api/v1/admin/users/{uid}/ban", json={"reason": "r" * 257})
    assert_problem_details(r_257, expected_status=422, expected_code="VALIDATION_FAILED")

    r_256 = superadmin_client.request("POST", f"/api/v1/admin/users/{uid}/ban", json={"reason": "r" * 256})
    assert r_256.status_code == 200


def test_t2_f11_06_bfla_hierarchy_cannot_ban_self(superadmin_client: KorganClient) -> None:
    me = superadmin_client.request("GET", "/api/v1/users/me")
    assert me.status_code == 200
    my_id = me.json()["id"]
    r_self = superadmin_client.request("POST", f"/api/v1/admin/users/{my_id}/ban", json={"reason": "self"})
    assert_problem_details(r_self, expected_status=403, expected_code="AUTH_FORBIDDEN")


@pytest.mark.strict_rl
def test_t2_f11_07_health_and_metrics_exempt_from_rate_limit(strict_rl_server: WadmServer) -> None:
    # Exhaust register limit (5 reqs -> 6th 429) and verify /health* and /metrics remain 200 OK
    for i in range(6):
        httpx.post(
            f"{strict_rl_server.base_url}/api/v1/auth/register",
            json={"email": unique_email(f"hlth{i}"), "password": "HealthExempt!2026"},
            timeout=5.0,
        )
    for path in ("/health", "/health/live", "/health/ready", "/metrics", "/api/health"):
        r = httpx.get(f"{strict_rl_server.base_url}{path}", timeout=5.0)
        assert r.status_code == 200, f"{path} unexpectedly rate-limited: {r.status_code}"


def test_t2_f11_08_method_not_allowed_405_problem_json(server: WadmServer) -> None:
    r = httpx.post(f"{server.base_url}/health", timeout=5.0)
    assert_problem_details(r, expected_status=405, expected_code="METHOD_NOT_ALLOWED")


# ---------------------------------------------------------------------------
# F12: WADM Middleware & /api/korgan/* Boundaries (6 cases)
# ---------------------------------------------------------------------------


def test_t2_f12_01_wadm_protected_api_still_requires_auth_401(server: WadmServer) -> None:
    r = httpx.get(f"{server.base_url}/api/users", timeout=5.0)
    assert r.status_code == 401


def test_t2_f12_02_korgan_extensions_reject_unauthenticated_and_non_admin(server: WadmServer) -> None:
    for method, path in (
        ("GET", "/api/korgan/status"),
        ("POST", "/api/korgan/audit/verify"),
        ("GET", "/api/korgan/audit-logs"),
        ("POST", f"/api/korgan/users/{uuid.uuid4()}/unlock"),
    ):
        r = httpx.request(method, f"{server.base_url}{path}", timeout=5.0)
        assert r.status_code in (401, 403), f"{method} {path} unexpectedly returned {r.status_code}"


def test_t2_f12_03_second_korgan_bootstrap_returns_409_conflict(
    wadm_admin: WadmClient, superadmin_client: KorganClient
) -> None:
    resp = wadm_admin.bootstrap_korgan_superadmin(
        email=unique_email("secondboot"), password="SecondBoot!2026", username="second_boot"
    )
    assert resp.status_code == 409, f"Expected 409 Conflict on second bootstrap, got {resp.status_code}: {resp.text}"


def test_t2_f12_04_audit_verify_wrong_method_405(wadm_admin: WadmClient) -> None:
    r = wadm_admin.request("GET", "/api/korgan/audit/verify")
    assert r.status_code in (404, 405)


def test_t2_f12_05_korgan_audit_logs_pagination_bounds(wadm_admin: WadmClient) -> None:
    for params in ({"page": 0}, {"per_page": 0}, {"per_page": 101}):
        r = wadm_admin.request("GET", "/api/korgan/audit-logs", params=params)
        assert r.status_code in (400, 422), f"Expected 400/422 for {params}, got {r.status_code}: {r.text}"


def test_t2_f12_06_korgan_unlock_not_found_and_malformed_uuid(wadm_admin: WadmClient) -> None:
    r_404 = wadm_admin.request("POST", f"/api/korgan/users/{uuid.uuid4()}/unlock")
    assert r_404.status_code == 404
    r_bad = wadm_admin.request("POST", "/api/korgan/users/not-a-uuid/unlock")
    assert r_bad.status_code in (400, 422, 404)


# ---------------------------------------------------------------------------
# F13: Backend Rust Test Suite Boundaries (5 cases)
# ---------------------------------------------------------------------------


@pytest.mark.rust_suite
def test_t2_f13_01_cargo_test_workspace_all_pass() -> None:
    proc = subprocess.run(
        ["cargo", "test", "--workspace"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"cargo test --workspace failed:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"


@pytest.mark.rust_suite
def test_t2_f13_02_sqlx_offline_cargo_check_succeeds() -> None:
    env = os.environ.copy()
    env["SQLX_OFFLINE"] = "true"
    proc = subprocess.run(
        ["cargo", "check", "--workspace", "--all-targets"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert proc.returncode == 0, f"SQLX_OFFLINE cargo check failed:\n{proc.stderr[-1500:]}"


@pytest.mark.rust_suite
def test_t2_f13_03_cargo_test_leaves_no_untracked_sqlite_dbs_in_repo_root() -> None:
    proc = subprocess.run(
        ["cargo", "test", "--workspace"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"cargo test --workspace failed:\n{proc.stderr[-1500:]}"
    for artifact in ("korgan.db", "korgan.db-wal", "korgan.db-shm", "wadm.db", "wadm.db-wal", "wadm.db-shm"):
        assert not (REPO_ROOT / artifact).exists(), f"Stray SQLite artifact left in repo root: {artifact}"


@pytest.mark.rust_suite
def test_t2_f13_04_wadm_characterization_tests_pass() -> None:
    proc = subprocess.run(
        ["cargo", "test", "--bin", "wadm", "characterization"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, f"WADM characterization tests failed:\n{proc.stderr[-1500:]}"


@pytest.mark.rust_suite
def test_t2_f13_05_korgan_strict_clippy_lints_pass() -> None:
    proc = subprocess.run(
        ["cargo", "clippy", "-p", "korgan", "--all-targets"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert proc.returncode == 0, f"cargo clippy -p korgan failed:\n{proc.stderr[-1500:]}"
