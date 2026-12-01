"""Shared pytest fixtures for the Korgan + WADM opaque-box E2E test suite."""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Iterator

import pytest
from playwright.sync_api import Browser, BrowserContext, Page, sync_playwright

from lib.client import KorganClient, WadmClient
from lib.server import DEFAULT_PORT, WadmServer
from lib.webauthn_cdp import VirtualAuthenticator


def unique_email(prefix: str = "e2e") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}@example.com"


def unique_username(prefix: str = "u") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


@pytest.fixture(scope="session")
def server() -> Iterator[WadmServer]:
    """Primary functional server with elevated rate limits and isolated temp WADM_DATA_DIR."""
    external_url = os.environ.get("WADM_BASE_URL")
    if external_url:
        srv = WadmServer.attach_external(external_url)
        srv.wait_ready(timeout_secs=15.0)
        yield srv
        return

    srv = WadmServer.start_isolated(port=DEFAULT_PORT, strict_rate_limits=False)
    try:
        yield srv
    finally:
        srv.cleanup()


@pytest.fixture()
def fresh_isolated_server(server: WadmServer) -> Iterator[WadmServer]:
    """Spin up a brand-new isolated server (atomically swapping the shared server if self-managed)."""
    if server.external:
        pytest.skip("Lifecycle-isolated server test requires self-managed mode (WADM_BASE_URL unset)")

    with server.swap_isolated(port=DEFAULT_PORT, strict_rate_limits=False) as isolated:
        yield isolated


@pytest.fixture()
def strict_rl_server(server: WadmServer) -> Iterator[WadmServer]:
    """Spin up a dedicated strict rate-limit server for Tier 2 429 & lockout tests."""
    if server.external:
        pytest.skip("Strict rate-limit test requires self-managed mode (WADM_BASE_URL unset)")

    with server.swap_isolated(port=DEFAULT_PORT, strict_rate_limits=True) as strict_srv:
        yield strict_srv


@pytest.fixture()
def korgan_client(server: WadmServer) -> Iterator[KorganClient]:
    client = KorganClient(server.base_url, client_type="cli")
    try:
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session", autouse=True)
def _wadm_admin_session(server: WadmServer) -> tuple[str, str | None, str | None]:
    client = WadmClient(server.base_url)
    try:
        token = client.ensure_admin_session()
        return token, client.password, client.totp_secret
    finally:
        client.close()


@pytest.fixture(scope="session")
def _wadm_admin_token(_wadm_admin_session: tuple[str, str | None, str | None]) -> str:
    return _wadm_admin_session[0]


@pytest.fixture()
def wadm_admin(
    server: WadmServer, _wadm_admin_session: tuple[str, str | None, str | None]
) -> Iterator[WadmClient]:
    token, password, totp_secret = _wadm_admin_session
    client = WadmClient(server.base_url, token=token, password=password, totp_secret=totp_secret)
    try:
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session")
def _korgan_superadmin_creds(server: WadmServer, _wadm_admin_token: str) -> tuple[str, str]:
    email = "superadmin@korgan.local"
    password = "SuperAdmin!2026Strong"
    wadm = WadmClient(server.base_url, token=_wadm_admin_token)
    try:
        resp = wadm.bootstrap_korgan_superadmin(
            email=email, password=password, username="korgan_superadmin"
        )
        assert resp.status_code in (200, 201, 409), (
            f"Unexpected /api/korgan/bootstrap response: {resp.status_code} {resp.text}"
        )
    finally:
        wadm.close()
    return email, password


@pytest.fixture()
def superadmin_client(
    server: WadmServer, _korgan_superadmin_creds: tuple[str, str]
) -> Iterator[KorganClient]:
    email, password = _korgan_superadmin_creds
    client = KorganClient(server.base_url, client_type="cli")
    try:
        resp = client.login(email=email, password=password)
        assert resp.status_code == 200, f"Superadmin login failed: {resp.status_code} {resp.text}"
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session")
def playwright_browser() -> Iterator[Browser]:
    headed = os.environ.get("WADM_E2E_HEADED") == "1"
    exec_path = os.environ.get("CHROMIUM_BIN", "/usr/bin/chromium")
    launch_kwargs: dict[str, object] = {"headless": not headed}
    if Path(exec_path).is_file():
        launch_kwargs["executable_path"] = exec_path

    with sync_playwright() as pw:
        browser = pw.chromium.launch(**launch_kwargs)
        try:
            yield browser
        finally:
            browser.close()


@pytest.fixture()
def browser_context(playwright_browser: Browser) -> Iterator[BrowserContext]:
    ctx = playwright_browser.new_context(ignore_https_errors=True)
    ctx.add_init_script("sessionStorage.setItem('root_warning_dismissed', 'true');")
    try:
        yield ctx
    finally:
        ctx.close()


@pytest.fixture()
def page(browser_context: BrowserContext) -> Iterator[Page]:
    pg = browser_context.new_page()
    try:
        yield pg
    finally:
        pg.close()


@pytest.fixture()
def webauthn_page(server: WadmServer, page: Page) -> Iterator[tuple[Page, VirtualAuthenticator]]:
    page.goto(server.localhost_url, wait_until="domcontentloaded")
    auth = VirtualAuthenticator.attach(page)
    try:
        yield page, auth
    finally:
        auth.remove()
