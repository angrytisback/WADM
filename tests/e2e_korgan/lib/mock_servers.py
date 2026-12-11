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


@dataclass
class MockCloudflareServer:
    """Local Cloudflare v4 stub (zones + dns_records) used via `WADM_CLOUDFLARE_API_BASE`.

    Real Cloudflare is never contacted by the suite. Records are kept in memory and every
    request is recorded so tests can assert on what WADM wrote.
    """

    token: str = "e2e-cloudflare-token-0123456789"
    zones: dict[str, str] = field(default_factory=lambda: {"zone-e2e": "example.com"})
    can_edit: bool = True
    records: list[dict[str, Any]] = field(default_factory=list)
    requests_seen: list[dict[str, Any]] = field(default_factory=list)
    _next_id: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _server: ThreadingHTTPServer | None = None
    _thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def zone_records(self, zone_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self.records if r["_zone"] == zone_id]

    def start(self) -> str:
        parent = self

        def envelope(result: Any) -> dict[str, Any]:
            return {"success": True, "errors": [], "messages": [], "result": result}

        def public(rec: dict[str, Any]) -> dict[str, Any]:
            return {k: v for k, v in rec.items() if not k.startswith("_")}

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, body: Any) -> None:
                payload = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _error(self, status: int, message: str) -> None:
                self._send(
                    status,
                    {"success": False, "errors": [{"code": 1000, "message": message}], "result": None},
                )

            def _body(self) -> Any:
                length = int(self.headers.get("Content-Length") or 0)
                if not length:
                    return {}
                try:
                    return json.loads(self.rfile.read(length))
                except ValueError:
                    return {}

            def _handle(self, method: str) -> None:
                body = self._body() if method in ("POST", "PUT") else {}
                url = urllib.parse.urlparse(self.path)
                segments = [s for s in url.path.split("/") if s]
                with parent._lock:
                    parent.requests_seen.append(
                        {"method": method, "path": url.path, "body": body, "auth": self.headers.get("Authorization")}
                    )
                    if self.headers.get("Authorization") != f"Bearer {parent.token}":
                        return self._error(401, "Invalid API token")
                    if method != "GET" and not parent.can_edit:
                        return self._error(403, "Authentication error")

                    if method == "GET" and segments == ["zones"]:
                        perms = ["#zone:read", "#dns_records:read"]
                        if parent.can_edit:
                            perms.append("#dns_records:edit")
                        return self._send(
                            200,
                            envelope(
                                [
                                    {"id": zid, "name": name, "status": "active", "permissions": perms}
                                    for zid, name in parent.zones.items()
                                ]
                            ),
                        )
                    if len(segments) >= 3 and segments[0] == "zones" and segments[2] == "dns_records":
                        zone = segments[1]
                        if zone not in parent.zones:
                            return self._error(404, "zone not found")
                        if len(segments) == 3 and method == "GET":
                            recs = [public(r) for r in parent.records if r["_zone"] == zone]
                            out = envelope(recs)
                            out["result_info"] = {"page": 1, "per_page": 100, "total_pages": 1}
                            return self._send(200, out)
                        if len(segments) == 3 and method == "POST":
                            parent._next_id += 1
                            rec = dict(body)
                            rec["id"] = f"rec{parent._next_id}"
                            rec["_zone"] = zone
                            if rec.get("type") == "TXT" and not str(rec.get("content", "")).startswith('"'):
                                rec["content"] = f'"{rec.get("content", "")}"'
                            parent.records.append(rec)
                            return self._send(200, envelope(public(rec)))
                        if len(segments) == 4 and method in ("PUT", "DELETE"):
                            for i, rec in enumerate(parent.records):
                                if rec["_zone"] == zone and rec["id"] == segments[3]:
                                    if method == "DELETE":
                                        parent.records.pop(i)
                                        return self._send(200, envelope({"id": segments[3]}))
                                    updated = dict(body)
                                    updated["id"] = segments[3]
                                    updated["_zone"] = zone
                                    if updated.get("type") == "TXT" and not str(updated.get("content", "")).startswith('"'):
                                        updated["content"] = f'"{updated.get("content", "")}"'
                                    parent.records[i] = updated
                                    return self._send(200, envelope(public(updated)))
                            return self._error(404, "record not found")
                    return self._error(404, "unknown endpoint")

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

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
