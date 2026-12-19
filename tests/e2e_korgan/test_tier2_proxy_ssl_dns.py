"""Tier 2: Reverse Proxy UI/API, SNI Domain Certificates, multi-provider DNS, and Plugin Store guard."""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

from conftest import unique_username
from lib.client import WadmClient
from lib.server import WadmServer
from test_tier1_web_ui import _sign_in_wadm_admin_ui_via_login

pytestmark = pytest.mark.tier2


def _create_user_client(server: WadmServer, admin: WadmClient, role: str) -> WadmClient:
    username = unique_username(role)
    password = f"{role.capitalize()}Pass!2026Strong"
    created = admin.request(
        "POST",
        "/api/users",
        json={"username": username, "password": password, "role": role},
    )
    assert created.status_code in (200, 201), created.text
    client = WadmClient(server.base_url)
    login = client.request(
        "POST",
        "/api/auth/login",
        json={"username": username, "password": password},
        use_auth=False,
    )
    assert login.status_code == 200, login.text
    client.token = login.json()["token"]
    return client


def test_t2_proxy_routes_crud_and_rbac(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    viewer = _create_user_client(server, wadm_admin, "viewer")
    operator = _create_user_client(server, wadm_admin, "operator")
    try:
        app_id = unique_username("e2eproxy")
        payload = {
            "id": f"route-{app_id}",
            "app_id": app_id,
            "domain": f"{app_id}.example.com",
            "path_prefix": None,
            "target_url": "http://127.0.0.1:19999",
            "websocket_support": True,
            "created_at": "2026-12-19T12:00:00Z",
        }

        # Viewer denied on all proxy route endpoints.
        assert viewer.request("GET", "/api/proxy/routes").status_code == 403
        assert viewer.request("POST", "/api/proxy/routes", json=payload).status_code == 403
        assert viewer.request("DELETE", f"/api/proxy/routes/{app_id}").status_code == 403

        # Operator can list, cannot mutate.
        assert operator.request("GET", "/api/proxy/routes").status_code == 200
        assert operator.request("POST", "/api/proxy/routes", json=payload).status_code == 403
        assert operator.request("DELETE", f"/api/proxy/routes/{app_id}").status_code == 403

        # Admin full CRUD.
        created = wadm_admin.request("POST", "/api/proxy/routes", json=payload)
        assert created.status_code == 201, created.text
        listed = wadm_admin.request("GET", "/api/proxy/routes")
        assert listed.status_code == 200
        assert any(r["app_id"] == app_id for r in listed.json())

        deleted = wadm_admin.request("DELETE", f"/api/proxy/routes/{app_id}")
        assert deleted.status_code == 200, deleted.text
    finally:
        viewer.close()
        operator.close()


@pytest.mark.browser
def test_t2_proxy_page_renders(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    page_errors: list[str] = []
    page.on("pageerror", lambda exc: page_errors.append(str(exc)))
    _sign_in_wadm_admin_ui_via_login(page, server, wadm_admin)

    with page.expect_response(
        lambda r: r.url.endswith("/api/proxy/routes") and r.request.method == "GET"
    ) as resp:
        page.locator("button.nav-link", has_text=re.compile(r"^\s*Reverse Proxy\s*$")).first.click()

    assert resp.value.status == 200
    expect(page.get_by_role("heading", name="Reverse Proxy").first).to_be_visible(timeout=8000)
    expect(page.get_by_role("button", name=re.compile(r"New Route", re.I))).to_be_visible()
    assert page_errors == [], f"Unexpected page errors: {page_errors}"


def test_t2_ssl_sni_certificates_crud_and_rbac(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    viewer = _create_user_client(server, wadm_admin, "viewer")
    try:
        # Viewer can read, cannot create or delete.
        assert viewer.request("GET", "/api/ssl/certificates").status_code == 200
        assert (
            viewer.request(
                "POST",
                "/api/ssl/certificates",
                json={"domain": "viewer-blocked.example.com", "mode": "self_signed"},
            ).status_code
            == 403
        )

        # Admin can create, list, and delete a self-signed SNI domain cert.
        domain = f"{unique_username('sni').replace('_', '-')}.example.com"
        created = wadm_admin.request(
            "POST",
            "/api/ssl/certificates",
            json={"domain": domain, "mode": "self_signed"},
        )
        assert created.status_code == 201, created.text
        cert_id = created.json()["id"]

        listed = wadm_admin.request("GET", "/api/ssl/certificates")
        assert listed.status_code == 200
        assert any(c["id"] == cert_id and c["domain"] == domain for c in listed.json())

        deleted = wadm_admin.request("DELETE", f"/api/ssl/certificates/{cert_id}")
        assert deleted.status_code == 200, deleted.text
        assert wadm_admin.request("DELETE", f"/api/ssl/certificates/{cert_id}").status_code == 404
    finally:
        viewer.close()


@pytest.mark.browser
def test_t2_ssl_sni_section_renders(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    page_errors: list[str] = []
    page.on("pageerror", lambda exc: page_errors.append(str(exc)))
    _sign_in_wadm_admin_ui_via_login(page, server, wadm_admin)

    with page.expect_response(
        lambda r: r.url.endswith("/api/ssl/certificates") and r.request.method == "GET"
    ) as resp:
        page.locator("button.nav-link", has_text=re.compile(r"^\s*SSL / TLS\s*$")).first.click()

    assert resp.value.status == 200
    expect(page.get_by_text("Domain Certificates (SNI)")).to_be_visible(timeout=8000)
    assert page_errors == [], f"Unexpected page errors: {page_errors}"


def test_t2_dns_multi_provider_and_plugin_offline_guard(
    wadm_admin: WadmClient,
) -> None:
    # DNS providers endpoint exposes both cloudflare and hetzner.
    providers = wadm_admin.request("GET", "/api/dns/providers")
    assert providers.status_code == 200, providers.text
    names = {p["provider"] for p in providers.json()}
    assert {"cloudflare", "hetzner"}.issubset(names)

    # Unknown DNS provider returns 404.
    unknown = wadm_admin.request(
        "PUT", "/api/dns/providers/nonexistent", json={"token": "abc123456"}
    )
    assert unknown.status_code == 404, unknown.text

    # Malformed Hetzner token is rejected with 400 (without hitting network).
    bad_hetzner = wadm_admin.request(
        "PUT", "/api/dns/providers/hetzner", json={"token": "bad token with spaces"}
    )
    assert bad_hetzner.status_code == 400, bad_hetzner.text

    # Plugin store offline fallback items have no fake downloads and refuse install with 404.
    catalog = wadm_admin.request("GET", "/api/plugins/store")
    assert catalog.status_code == 200, catalog.text
    items = catalog.json()
    assert len(items) > 0
    if items[0].get("downloads") == {}:
        install = wadm_admin.request("POST", f"/api/plugins/store/{items[0]['id']}/install")
        assert install.status_code == 404, install.text
