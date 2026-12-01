"""Ephemeral local HTTP stub servers for HIBP k-Anonymity and OAuth2 opaque-box tests."""

from __future__ import annotations

import hashlib
import json
import threading
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass
class MockHibpServer:
    """Local k-Anonymity `/range/{prefix}` stub implementing NIST SP 800-63B HIBP API."""

    breached_passwords: set[str] = field(default_factory=set)
    force_status: int | None = None
    requests_seen: list[str] = field(default_factory=list)
    _server: ThreadingHTTPServer | None = None
    _thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self) -> str:
        parent = self
        breached_hashes: dict[str, list[tuple[str, int]]] = {}
        for pwd in self.breached_passwords:
            digest = hashlib.sha1(pwd.encode("utf-8")).hexdigest().upper()
            breached_hashes.setdefault(digest[:5], []).append((digest[5:], 99999))

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                parent.requests_seen.append(self.path)
                if parent.force_status is not None:
                    self.send_response(parent.force_status)
                    self.end_headers()
                    return
                path_clean = self.path.split("?", 1)[0]
                if path_clean.startswith("/range/"):
                    prefix = path_clean.split("/range/", 1)[1][:5].upper()
                else:
                    prefix = path_clean.lstrip("/")[:5].upper()
                if not prefix or len(prefix) < 5:
                    self.send_response(404)
                    self.end_headers()
                    return
                lines = [f"{suffix}:{count}" for suffix, count in breached_hashes.get(prefix, [])]
                payload = "\r\n".join(lines).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=2.0)


@dataclass
class MockOAuthServer:
    """Minimal local OAuth2 token/userinfo stub for callback tests if provider URLs are configurable."""

    subject_id: str = "oauth-sub-12345"
    email: str = "oauth.user@example.com"
    _server: ThreadingHTTPServer | None = None
    _thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self) -> str:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                params = urllib.parse.parse_qs(body)
                if params.get("code", [""])[0] == "invalid_code":
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"invalid_grant"}')
                    return
                resp = json.dumps(
                    {
                        "access_token": "mock-oauth-access-token",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def do_GET(self) -> None:
                resp = json.dumps(
                    {
                        "sub": parent.subject_id,
                        "id": parent.subject_id,
                        "email": parent.email,
                        "email_verified": True,
                        "name": "OAuth Test User",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=2.0)


def _self_test() -> None:
    import httpx

    hibp = MockHibpServer(breached_passwords={"P@ssword123!"})
    url = hibp.start()
    try:
        sha1 = hashlib.sha1(b"P@ssword123!").hexdigest().upper()
        r = httpx.get(f"{url}/range/{sha1[:5]}")
        assert r.status_code == 200 and sha1[5:] in r.text
    finally:
        hibp.stop()
    print("mock_servers.py self-test OK")


if __name__ == "__main__":
    _self_test()
