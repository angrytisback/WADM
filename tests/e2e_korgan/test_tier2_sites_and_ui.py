"""Tier 2: Sites (/api/sites/*) and customizable UI preferences (/api/ui/preferences)."""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

from conftest import unique_username
from lib.client import WadmClient
from lib.server import WadmServer
from test_tier1_web_ui import _sign_in_wadm_admin_ui_via_login

pytestmark = pytest.mark.tier2


def _create_viewer(server: WadmServer, admin: WadmClient) -> WadmClient:
    username = unique_username("viewer")
    password = "ViewerPass!2026Strong"
    created = admin.request(
        "POST",
        "/api/users",
        json={"username": username, "password": password, "role": "viewer"},
    )
    assert created.status_code in (200, 201), created.text
    viewer = WadmClient(server.base_url)
    login = viewer.request(
        "POST",
        "/api/auth/login",
        json={"username": username, "password": password},
        use_auth=False,
    )
    assert login.status_code == 200, login.text
    viewer.token = login.json()["token"]
    return viewer


def test_t2_ui_01_preferences_isolation_and_validation(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    viewer = _create_viewer(server, wadm_admin)
    try:
        # Unauthenticated access is rejected.
        anon = WadmClient(server.base_url)
        try:
            assert anon.request("GET", "/api/ui/preferences", use_auth=False).status_code == 401
        finally:
            anon.close()

        # Admin saves a customized layout; viewer remains isolated.
        admin_layout = {
            "sidebar_order": [],
            "sidebar_groups": [],
            "pinned_ids": ["sites", "docker"],
            "hidden_nav_ids": ["gpu"],
            "dashboard_widgets": ["sites-overview", "system-load"],
            "hidden_widget_ids": [],
        }
        put_admin = wadm_admin.request("PUT", "/api/ui/preferences", json=admin_layout)
        assert put_admin.status_code == 200, put_admin.text

        viewer_layout = {
            "sidebar_order": [],
            "sidebar_groups": [],
            "pinned_ids": ["logs"],
            "hidden_nav_ids": [],
            "dashboard_widgets": [],
            "hidden_widget_ids": ["package-updates"],
        }
        put_viewer = viewer.request("PUT", "/api/ui/preferences", json=viewer_layout)
        assert put_viewer.status_code == 200, put_viewer.text

        got_admin = wadm_admin.request("GET", "/api/ui/preferences")
        assert got_admin.status_code == 200
        assert got_admin.json()["layout"]["pinned_ids"] == ["sites", "docker"]

        got_viewer = viewer.request("GET", "/api/ui/preferences")
        assert got_viewer.status_code == 200
        assert got_viewer.json()["layout"]["pinned_ids"] == ["logs"]
        assert got_viewer.json()["layout"]["hidden_widget_ids"] == ["package-updates"]

        # Unsafe identifiers are rejected before persistence.
        bad = viewer.request(
            "PUT",
            "/api/ui/preferences",
            json={"pinned_ids": ["<script>alert(1)</script>"]},
        )
        assert bad.status_code == 400, bad.text

        # Reset removes only the caller's layout.
        deleted = wadm_admin.request("DELETE", "/api/ui/preferences")
        assert deleted.status_code == 200, deleted.text
        after_reset = wadm_admin.request("GET", "/api/ui/preferences")
        assert after_reset.status_code == 200
        assert after_reset.json()["layout"] is None
        assert viewer.request("GET", "/api/ui/preferences").json()["layout"]["pinned_ids"] == ["logs"]
    finally:
        viewer.close()


@pytest.mark.browser
def test_t2_ui_02_edit_mode_persists_across_reload(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    # Ensure a clean starting layout for the admin session.
    assert wadm_admin.request("DELETE", "/api/ui/preferences").status_code == 200

    _sign_in_wadm_admin_ui_via_login(page, server, wadm_admin)

    edit_btn = page.get_by_role("button", name="Edit Layout")
    expect(edit_btn).to_be_visible(timeout=8000)
    edit_btn.click()

    expect(page.get_by_role("button", name="Done")).to_be_visible()
    expect(page.get_by_role("button", name="Reset Layout")).to_be_visible()

    with page.expect_response(
        lambda r: "/api/ui/preferences" in r.url and r.request.method == "PUT"
    ) as put_resp:
        page.get_by_role("button", name="Pin Docker").click()
    assert put_resp.value.status == 200

    page.get_by_role("button", name="Done").click()
    pinned_section = page.locator('section[aria-label="PINNED"]')
    expect(pinned_section).to_be_visible()
    expect(pinned_section.get_by_role("button", name="Docker")).to_be_visible()

    # Reload and verify server-persisted pinned state survives.
    page.reload(wait_until="domcontentloaded")
    expect(page.locator('section[aria-label="PINNED"]')).to_be_visible(timeout=8000)
    expect(
        page.locator('section[aria-label="PINNED"]').get_by_role("button", name="Docker")
    ).to_be_visible()

    # Reset back to default layout cleanly.
    page.get_by_role("button", name="Edit Layout").click()
    with page.expect_response(
        lambda r: "/api/ui/preferences" in r.url and r.request.method == "DELETE"
    ) as del_resp:
        page.get_by_role("button", name="Reset Layout").click()
    assert del_resp.value.status == 200
    expect(page.locator('section[aria-label="PINNED"]')).to_have_count(0)


def test_t2_sites_01_catalog_validation_and_rbac(
    server: WadmServer, wadm_admin: WadmClient
) -> None:
    runtimes = wadm_admin.request("GET", "/api/sites/runtimes")
    assert runtimes.status_code == 200, runtimes.text
    catalog = runtimes.json()
    assert catalog["nginx"] == ["1.24", "1.26", "1.27"]
    assert catalog["php"] == ["8.1", "8.2", "8.3", "8.4"]
    assert catalog["default_nginx"] in catalog["nginx"]
    assert catalog["default_php"] in catalog["php"]
    assert isinstance(catalog["docker_available"], bool)

    # Disallowed runtime versions and invalid domains are rejected with 400.
    bad_domain = wadm_admin.request(
        "POST",
        "/api/sites",
        json={"domain": "not a domain", "runtime_kind": "php_nginx"},
    )
    assert bad_domain.status_code == 400, bad_domain.text

    bad_php = wadm_admin.request(
        "POST",
        "/api/sites",
        json={
            "domain": "badphp.example.com",
            "runtime_kind": "php_nginx",
            "nginx_version": "1.26",
            "php_version": "5.6",
        },
    )
    assert bad_php.status_code == 400, bad_php.text

    bad_nginx = wadm_admin.request(
        "POST",
        "/api/sites",
        json={
            "domain": "badnginx.example.com",
            "runtime_kind": "static",
            "nginx_version": "latest",
        },
    )
    assert bad_nginx.status_code == 400, bad_nginx.text

    # Invalid aliases and aliases duplicating the primary domain are rejected with 400.
    bad_alias = wadm_admin.request(
        "POST",
        "/api/sites",
        json={
            "domain": "valid.example.com",
            "runtime_kind": "static",
            "aliases": ["not a domain"],
        },
    )
    assert bad_alias.status_code == 400, bad_alias.text

    dup_alias = wadm_admin.request(
        "POST",
        "/api/sites",
        json={
            "domain": "valid.example.com",
            "runtime_kind": "static",
            "aliases": ["valid.example.com"],
        },
    )
    assert dup_alias.status_code == 400, dup_alias.text

    sites_resp = wadm_admin.request("GET", "/api/sites")
    assert sites_resp.status_code == 200, sites_resp.text
    sites_list = sites_resp.json()
    assert isinstance(sites_list, list)
    for site in sites_list:
        assert "aliases" in site
        assert "ssl_enabled" in site

    # Viewer can read sites & catalog, but cannot mutate or read config/logs.
    viewer = _create_viewer(server, wadm_admin)
    try:
        assert viewer.request("GET", "/api/sites/runtimes").status_code == 200
        assert viewer.request("GET", "/api/sites").status_code == 200
        for method, path, body in [
            (
                "POST",
                "/api/sites",
                {"domain": "forbidden.example.com", "runtime_kind": "static"},
            ),
            ("PATCH", "/api/sites/missing/runtime", {"nginx_version": "1.27"}),
            ("POST", "/api/sites/missing/restart", None),
            ("GET", "/api/sites/missing/config", None),
            (
                "PUT",
                "/api/sites/missing/config",
                {
                    "php": {
                        "memory_limit": "128M",
                        "upload_max_filesize": "32M",
                        "post_max_size": "32M",
                        "max_execution_time": 60,
                        "display_errors": False,
                    },
                    "custom_nginx": "",
                },
            ),
            ("GET", "/api/sites/missing/logs", None),
            ("DELETE", "/api/sites/missing", None),
        ]:
            resp = viewer.request(method, path, json=body)
            assert resp.status_code == 403, f"{method} {path} -> {resp.status_code} {resp.text}"
    finally:
        viewer.close()


@pytest.mark.browser
def test_t2_sites_02_sites_page_renders_and_shows_catalog(
    server: WadmServer, wadm_admin: WadmClient, page: Page
) -> None:
    page_errors: list[str] = []
    page.on("pageerror", lambda exc: page_errors.append(str(exc)))

    _sign_in_wadm_admin_ui_via_login(page, server, wadm_admin)

    with (
        page.expect_response(
            lambda r: "/api/sites/runtimes" in r.url and r.request.method == "GET"
        ) as rt_resp,
        page.expect_response(
            lambda r: r.url.endswith("/api/sites") and r.request.method == "GET"
        ) as sites_resp,
    ):
        page.locator("button.nav-link", has_text=re.compile(r"^\s*Sites / Web\s*$")).first.click()

    assert rt_resp.value.status == 200
    assert sites_resp.value.status == 200
    expect(page.get_by_role("heading", name="Sites", exact=True)).to_be_visible(timeout=8000)

    new_site_btn = page.get_by_role("button", name=re.compile(r"New Site", re.I))
    expect(new_site_btn).to_be_visible()
    if new_site_btn.is_enabled():
        new_site_btn.click()
        expect(page.get_by_label("Nginx version")).to_be_visible()
        expect(page.get_by_label("PHP version")).to_be_visible()
        expect(page.get_by_label(re.compile(r"Aliases", re.I))).to_be_visible()
        expect(page.locator("option[value='1.26']")).to_have_count(1)
        expect(page.locator("option[value='8.3']")).to_have_count(1)
        page.get_by_role("button", name="Cancel").click()
    else:
        expect(page.get_by_role("alert")).to_contain_text("Docker is not available")

    assert page_errors == [], f"Unexpected page errors: {page_errors}"
