"""Typed httpx API clients for Korgan IAM and WADM native/admin endpoints."""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx

from .server import E2E_SETUP_TOKEN, WadmServer
from .totp import generate_totp


def parse_set_cookie_attrs(raw_header: str) -> tuple[str, str, dict[str, str | bool]]:
    """Parse a Set-Cookie header into `(name, value, attrs)`."""
    segments = [seg.strip() for seg in raw_header.split(";") if seg.strip()]
    name, _, value = segments[0].partition("=")
    attrs: dict[str, str | bool] = {}
    for seg in segments[1:]:
        if "=" in seg:
            k, v = seg.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[seg.strip().lower()] = True
    return name.strip(), value.strip(), attrs


@dataclass
class KorganClient:
    """Opaque-box HTTP client for Korgan routes with explicit cookie/Bearer/header control."""

    base_url: str
    client_type: str = "cli"
    origin: str | None = None
    device_name: str | None = "e2e-test-client"
    access_token: str | None = None
    refresh_token: str | None = None
    cookies: dict[str, str] = field(default_factory=dict)
    _http: httpx.Client = field(init=False)

    def __post_init__(self) -> None:
        self._http = httpx.Client(base_url=self.base_url.rstrip("/"), timeout=15.0)

    def close(self) -> None:
        self._http.close()

    def _build_headers(
        self,
        *,
        use_auth: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "X-Request-Id": str(uuid.uuid4()),
        }
        if self.client_type:
            headers["X-Client-Type"] = self.client_type
        if self.device_name:
            headers["X-Device-Name"] = self.device_name
        if self.origin:
            headers["Origin"] = self.origin
        if use_auth and self.access_token and self.client_type != "web":
            headers["Authorization"] = f"Bearer {self.access_token}"
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def _ingest_set_cookies(self, resp: httpx.Response) -> None:
        for raw in resp.headers.get_list("set-cookie"):
            name, value, attrs = parse_set_cookie_attrs(raw)
            max_age = attrs.get("max-age")
            if value == "" or str(max_age) == "0":
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value

    def request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        data: Any = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        use_auth: bool = True,
        capture_cookies: bool = True,
    ) -> httpx.Response:
        req_headers = self._build_headers(use_auth=use_auth, extra_headers=headers)
        resp = self._http.request(
            method,
            path,
            json=json,
            data=data,
            params=params,
            headers=req_headers,
            follow_redirects=False,
        )
        if capture_cookies:
            self._ingest_set_cookies(resp)
        return resp

    def register(
        self,
        *,
        email: str,
        password: str,
        username: str | None = None,
    ) -> httpx.Response:
        payload: dict[str, Any] = {"email": email, "password": password}
        if username is not None:
            payload["username"] = username
        return self.request("POST", "/api/v1/auth/register", json=payload, use_auth=False)

    def verify_email(self, token: str) -> httpx.Response:
        return self.request("POST", "/api/v1/auth/verify-email", json={"token": token}, use_auth=False)

    def login(
        self,
        *,
        email: str,
        password: str,
        device_name: str | None = None,
        store_tokens: bool = True,
    ) -> httpx.Response:
        payload: dict[str, Any] = {"email": email, "password": password}
        if device_name is not None:
            payload["device_name"] = device_name
        resp = self.request("POST", "/api/v1/auth/login", json=payload, use_auth=False)
        if store_tokens and resp.status_code == 200:
            data = resp.json()
            if "access_token" in data:
                self.access_token = data["access_token"]
            if "refresh_token" in data:
                self.refresh_token = data["refresh_token"]
        return resp

    def mfa_verify(self, *, mfa_ticket: str, code: str, store_tokens: bool = True) -> httpx.Response:
        resp = self.request(
            "POST",
            "/api/v1/auth/mfa/verify",
            json={"mfa_ticket": mfa_ticket, "code": code, "device_name": self.device_name},
            use_auth=False,
        )
        if store_tokens and resp.status_code == 200:
            data = resp.json()
            if "access_token" in data:
                self.access_token = data["access_token"]
            if "refresh_token" in data:
                self.refresh_token = data["refresh_token"]
        return resp

    def refresh(self, *, refresh_token: str | None = None, store_tokens: bool = True) -> httpx.Response:
        body: dict[str, Any] | None = None
        if self.client_type != "web":
            tok = refresh_token if refresh_token is not None else self.refresh_token
            body = {"refresh_token": tok} if tok is not None else {}
        resp = self.request("POST", "/api/v1/auth/refresh", json=body, use_auth=False)
        if store_tokens and resp.status_code == 200:
            data = resp.json()
            if "access_token" in data:
                self.access_token = data["access_token"]
            if "refresh_token" in data:
                self.refresh_token = data["refresh_token"]
        return resp

    def logout(self) -> httpx.Response:
        resp = self.request("POST", "/api/v1/auth/logout", json={})
        if resp.status_code == 204:
            self.access_token = None
            self.refresh_token = None
        return resp


def register_verify_and_login(
    server: WadmServer,
    *,
    email: str,
    password: str,
    username: str | None = None,
    client_type: str = "cli",
    origin: str | None = None,
    device_name: str | None = "e2e-device",
) -> tuple[KorganClient, dict[str, Any]]:
    """Register a user, capture verification token from console/SMTP, verify, and log in."""
    client = KorganClient(
        server.base_url,
        client_type=client_type,
        origin=origin or (server.base_url if client_type == "web" else None),
        device_name=device_name,
    )
    reg_resp = client.register(email=email, password=password, username=username)
    assert reg_resp.status_code == 201, f"Register failed: {reg_resp.status_code} {reg_resp.text}"
    token = server.wait_for_email_token(recipient=email, kind="verify")
    ver_resp = client.verify_email(token)
    assert ver_resp.status_code == 200, f"Verify email failed: {ver_resp.status_code} {ver_resp.text}"
    login_resp = client.login(email=email, password=password, device_name=device_name)
    assert login_resp.status_code == 200, f"Login failed: {login_resp.status_code} {login_resp.text}"
    return client, {"register": reg_resp.json(), "login": login_resp.json()}


@dataclass
class WadmClient:
    """Opaque-box HTTP client for WADM native API & `/api/korgan/*` admin extensions."""

    base_url: str
    token: str | None = None
    password: str | None = None
    totp_secret: str | None = None
    _http: httpx.Client = field(init=False)

    def __post_init__(self) -> None:
        self._http = httpx.Client(base_url=self.base_url.rstrip("/"), timeout=15.0)

    def close(self) -> None:
        self._http.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        use_auth: bool = True,
    ) -> httpx.Response:
        req_headers: dict[str, str] = dict(headers or {})
        if use_auth and self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"
        return self._http.request(method, path, json=json, params=params, headers=req_headers)

    def ensure_admin_session(
        self,
        *,
        password: str = "WadmAdmin!2026Secure",
        totp_secret: str | None = None,
        totp_code: str | None = None,
    ) -> str:
        """Complete WADM initial setup if needed and log in as WADM admin."""
        status = self.request("GET", "/api/auth/status", use_auth=False)
        assert status.status_code == 200, f"/api/auth/status failed: {status.status_code} {status.text}"
        if status.json().get("setup_required"):
            setup_headers = {"X-Setup-Token": E2E_SETUP_TOKEN}
            init_resp = self.request(
                "POST", "/api/auth/setup/init", headers=setup_headers, use_auth=False
            )
            assert init_resp.status_code == 200, f"setup/init failed: {init_resp.status_code} {init_resp.text}"
            secret = init_resp.json()["secret"]
            # WADM uses SHA256 TOTP (with SHA1 fallback)
            code = generate_totp(secret, algorithm="sha256")
            confirm_resp = self.request(
                "POST",
                "/api/auth/setup/confirm",
                json={"password": password, "code": code, "secret": secret},
                headers=setup_headers,
                use_auth=False,
            )
            assert confirm_resp.status_code == 200, (
                f"setup/confirm failed: {confirm_resp.status_code} {confirm_resp.text}"
            )
            self.token = confirm_resp.json()["token"]
            self.password = password
            self.totp_secret = secret
            return self.token

        if self.token:
            me = self.request("GET", "/api/auth/me")
            if me.status_code == 200:
                return self.token

        env_token = os.environ.get("WADM_ADMIN_TOKEN")
        if env_token:
            self.token = env_token
            if self.request("GET", "/api/auth/me").status_code == 200:
                return self.token
            self.token = None

        pwd = self.password or os.environ.get("WADM_ADMIN_PASSWORD", password)
        secret = totp_secret or self.totp_secret or os.environ.get("WADM_ADMIN_TOTP_SECRET")
        resolved_code = (
            totp_code
            or os.environ.get("WADM_ADMIN_TOTP_CODE")
            or (generate_totp(secret, algorithm="sha256") if secret else None)
        )
        login_payload: dict[str, Any] = {
            "username": os.environ.get("WADM_ADMIN_USER", "admin"),
            "password": pwd,
        }
        if resolved_code is not None:
            login_payload["code"] = resolved_code
        login_resp = self.request("POST", "/api/auth/login", json=login_payload, use_auth=False)
        if login_resp.status_code == 200 and "token" in login_resp.json():
            self.token = login_resp.json()["token"]
            self.password = pwd
            if secret:
                self.totp_secret = secret
            return self.token

        raise RuntimeError(
            "WADM setup was already completed and /api/auth/login fallback failed "
            f"({login_resp.status_code}: {login_resp.text})"
        )

    def bootstrap_korgan_superadmin(
        self,
        *,
        email: str = "superadmin@korgan.local",
        password: str = "SuperAdmin!2026Strong",
        username: str = "korgan_superadmin",
    ) -> httpx.Response:
        return self.request(
            "POST",
            "/api/korgan/bootstrap",
            json={"email": email, "password": password, "username": username},
        )
