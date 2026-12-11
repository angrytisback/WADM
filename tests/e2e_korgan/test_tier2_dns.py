"""Tier 2: one-click DNS (Cloudflare connection, plans, token handling, role boundary).

Real Cloudflare is never contacted: WADM talks to `MockCloudflareServer` through the
test-only `WADM_CLOUDFLARE_API_BASE` override.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterator

import pytest
from playwright.sync_api import Page, expect

from conftest import unique_username
from lib.client import WadmClient
from lib.mock_servers import MockCloudflareServer
from lib.server import DEFAULT_PORT, WadmServer
from test_tier1_web_ui import _sign_in_wadm_admin_ui_via_login

pytestmark = pytest.mark.tier2

# Documentation ranges are not public; 8.8.8.8 is, and nothing is ever sent to it.
PUBLIC_IP = "8.8.8.8"
PANEL_HOST = "panel.example.com"


@pytest.fixture()
def cloudflare() -> Iterator[MockCloudflareServer]:
    mock = MockCloudflareServer()
    mock.start()
    try:
        yield mock
    finally:
        mock.stop()


@pytest.fixture()
def dns_server(server: WadmServer, cloudflare: MockCloudflareServer) -> Iterator[WadmServer]:
    """A fresh isolated WADM whose Cloudflare API base points at the mock."""
    if server.external:
        pytest.skip("DNS E2E needs a self-managed server (WADM_BASE_URL unset)")
    with server.swap_isolated(
        port=DEFAULT_PORT,
        strict_rate_limits=False,
        extra_env={"WADM_CLOUDFLARE_API_BASE": cloudflare.base_url},
    ) as isolated:
        yield isolated


@pytest.fixture()
def dns_admin(dns_server: WadmServer) -> Iterator[WadmClient]:
    client = WadmClient(dns_server.base_url)
    client.ensure_admin_session()
    try:
        yield client
    finally:
        client.close()


def _wait_job(client: WadmClient, job_id: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        resp = client.request("GET", f"/api/jobs/{job_id}")
        assert resp.status_code == 200, resp.text
        job = resp.json()
        if job["status"] in ("completed", "failed"):
            return job
        time.sleep(0.2)
    raise AssertionError(f"job {job_id} did not finish in {timeout}s")


def test_t2_dns_01_connect_preview_apply_revert_panel_hostname(
    dns_server: WadmServer, dns_admin: WadmClient, cloudflare: MockCloudflareServer, page: Page
) -> None:
    # UI: the admin connects Cloudflare with the token from the DNS page.
    _sign_in_wadm_admin_ui_via_login(page, dns_server, dns_admin)
    page.locator("button.nav-link", has_text=re.compile(r"^\s*DNS\s*$")).first.click()
    token_input = page.locator('input[type="password"]').first
    expect(token_input).to_be_visible(timeout=8000)
    token_input.fill(cloudflare.token)
    with page.expect_response(
        lambda r: "/api/dns/providers/cloudflare" in r.url and r.request.method == "PUT"
    ) as connect:
        page.get_by_role("button", name=re.compile(r"connect", re.I)).first.click()
    assert connect.value.status == 200
    # The connected zone shows up in the zone picker.
    expect(page.locator("option[value='zone-e2e']")).to_have_count(1, timeout=8000)

    # API: the preview is a stored plan; nothing is written until it is applied.
    plan_resp = dns_admin.request(
        "POST", "/api/dns/plans", json={"kind": "panel", "domain": PANEL_HOST, "ip": PUBLIC_IP}
    )
    assert plan_resp.status_code == 200, plan_resp.text
    plan = plan_resp.json()
    assert plan["status"] == "pending"
    assert cloudflare.zone_records("zone-e2e") == [], "previewing must not write"

    apply = dns_admin.request("POST", f"/api/dns/plans/{plan['id']}/apply", json={})
    assert apply.status_code == 200, apply.text
    assert _wait_job(dns_admin, apply.json()["job_id"])["status"] == "completed"
    written = cloudflare.zone_records("zone-e2e")
    assert [(r["type"], r["name"], r["content"], r.get("proxied")) for r in written] == [
        ("A", PANEL_HOST, PUBLIC_IP, False)
    ]
    assert written[0].get("comment") == "managed by wadm"

    revert = dns_admin.request("POST", f"/api/dns/plans/{plan['id']}/revert", json={})
    assert revert.status_code == 200, revert.text
    assert _wait_job(dns_admin, revert.json()["job_id"])["status"] == "completed"
    assert cloudflare.zone_records("zone-e2e") == [], "revert removes what the plan created"


def test_t2_dns_02_viewer_cannot_use_dns(dns_server: WadmServer, dns_admin: WadmClient) -> None:
    username = unique_username("viewer")
    password = "ViewerPass!2026Strong"
    created = dns_admin.request(
        "POST", "/api/users", json={"username": username, "password": password, "role": "viewer"}
    )
    assert created.status_code in (200, 201), created.text

    viewer = WadmClient(dns_server.base_url)
    try:
        login = viewer.request(
            "POST", "/api/auth/login", json={"username": username, "password": password}, use_auth=False
        )
        assert login.status_code == 200, login.text
        viewer.token = login.json()["token"]
        for method, path, body in [
            ("GET", "/api/dns/providers", None),
            ("PUT", "/api/dns/providers/cloudflare", {"token": "irrelevant"}),
            ("GET", "/api/dns/zones", None),
            ("POST", "/api/dns/plans", {"kind": "panel", "domain": PANEL_HOST, "ip": PUBLIC_IP}),
        ]:
            resp = viewer.request(method, path, json=body)
            assert resp.status_code == 403, f"{method} {path} -> {resp.status_code} {resp.text}"
    finally:
        viewer.close()


def test_t2_dns_03_token_never_appears_in_any_response(
    dns_server: WadmServer, dns_admin: WadmClient, cloudflare: MockCloudflareServer
) -> None:
    seen: list[tuple[str, str]] = []

    def call(method: str, path: str, body: dict | None = None):
        resp = dns_admin.request(method, path, json=body)
        seen.append((f"{method} {path}", resp.text))
        return resp

    assert call("PUT", "/api/dns/providers/cloudflare", {"token": cloudflare.token}).status_code == 200
    call("GET", "/api/dns/providers")
    call("GET", "/api/dns/zones")
    call("GET", "/api/dns/zones/zone-e2e/records")
    plan = call("POST", "/api/dns/plans", {"kind": "panel", "domain": PANEL_HOST, "ip": PUBLIC_IP}).json()
    call("GET", f"/api/dns/plans/{plan['id']}")
    applied = call("POST", f"/api/dns/plans/{plan['id']}/apply", {})
    _wait_job(dns_admin, applied.json()["job_id"])
    audit = call("GET", "/api/audit-logs")
    assert audit.status_code == 200 and "DNS_PROVIDER_CONNECT" in audit.text, "the audit trail must record the connect"
    assert call("GET", f"/api/jobs/{applied.json()['job_id']}").status_code == 200
    # A wrong token must not be echoed back either.
    bad = "wrong-token-should-not-be-echoed-1234"
    assert call("PUT", "/api/dns/providers/cloudflare", {"token": bad}).status_code in (400, 401, 403, 409)

    for label, text in seen:
        assert cloudflare.token not in text, f"token leaked in {label}"
        assert bad not in text, f"rejected token echoed in {label}"

    # And the Cloudflare mock only ever saw it as a Bearer credential from WADM.
    assert any(r["auth"] == f"Bearer {cloudflare.token}" for r in cloudflare.requests_seen)
