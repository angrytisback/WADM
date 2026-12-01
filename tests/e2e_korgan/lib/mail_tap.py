"""Opaque-box email token extraction from WADM console output or a local SMTP sink."""

from __future__ import annotations

import asyncio
import email
import email.policy
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

# Matches URLs like http://127.0.0.1:8168/verify-email?token=abc... or /reset-password?token=abc...
VERIFY_TOKEN_RE = re.compile(r"/verify-email\?token=([A-Za-z0-9_\-\.=]+)")
RESET_TOKEN_RE = re.compile(r"/reset-password\?token=([A-Za-z0-9_\-\.=]+)")
CONSOLE_EMAIL_MARKER = "[DEV EMAIL DISPATCHED TO CONSOLE]"
CONSOLE_BLOCK_END = "--------------------------------------------------------------------------------"


@dataclass
class CapturedEmail:
    recipient: str
    subject: str
    body: str
    verify_token: str | None = None
    reset_token: str | None = None


def parse_console_emails(log_text: str) -> list[CapturedEmail]:
    """Parse all `[DEV EMAIL DISPATCHED TO CONSOLE]` blocks from wadm stdout/stderr."""
    emails: list[CapturedEmail] = []
    # Split around marker occurrences
    parts = log_text.split(CONSOLE_EMAIL_MARKER)
    for chunk in parts[1:]:
        # Limit chunk up to the closing dashed line if present
        end_idx = chunk.find(CONSOLE_BLOCK_END)
        block = chunk[:end_idx] if end_idx != -1 else chunk[:4096]

        to_match = re.search(r"TO:\s*([^\r\n]+)", block)
        subj_match = re.search(r"SUBJECT:\s*([^\r\n]+)", block)
        v_match = VERIFY_TOKEN_RE.search(block)
        r_match = RESET_TOKEN_RE.search(block)

        emails.append(
            CapturedEmail(
                recipient=to_match.group(1).strip() if to_match else "",
                subject=subj_match.group(1).strip() if subj_match else "",
                body=block,
                verify_token=v_match.group(1) if v_match else None,
                reset_token=r_match.group(1) if r_match else None,
            )
        )
    return emails


def extract_latest_token(
    log_text: str,
    *,
    recipient: str,
    kind: str,
    skip_tokens: set[str] | None = None,
) -> str | None:
    """Return the latest verify or reset token for `recipient` from captured logs."""
    target = recipient.strip().lower()
    skipped = skip_tokens or set()
    for msg in reversed(parse_console_emails(log_text)):
        if msg.recipient.strip().lower() != target:
            continue
        tok = msg.verify_token if kind == "verify" else msg.reset_token
        if tok and tok not in skipped:
            return tok
    return None


def wait_for_console_token(
    get_log_text: Callable[[], str],
    *,
    recipient: str,
    kind: str,
    timeout_secs: float = 8.0,
    skip_tokens: set[str] | None = None,
) -> str:
    """Poll `get_log_text()` until a matching verification or reset token appears."""
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        token = extract_latest_token(
            get_log_text(),
            recipient=recipient,
            kind=kind,
            skip_tokens=skip_tokens,
        )
        if token:
            return token
        time.sleep(0.1)
    raise TimeoutError(
        f"Timed out after {timeout_secs}s waiting for {kind} email token for {recipient!r} in console logs"
    )


@dataclass
class LocalSmtpSink:
    """Minimal pure-stdlib asyncio SMTP sink for opaque-box SMTP mail tests."""

    host: str = "127.0.0.1"
    port: int = 0
    messages: list[CapturedEmail] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _loop: asyncio.AbstractEventLoop | None = None
    _thread: threading.Thread | None = None
    _ready: threading.Event = field(default_factory=threading.Event)
    _stop_event: asyncio.Event | None = None

    def start(self) -> int:
        self._ready.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5.0):
            raise RuntimeError("LocalSmtpSink failed to start within 5s")
        return self.port

    def stop(self) -> None:
        if self._loop and self._stop_event:
            self._loop.call_soon_threadsafe(self._stop_event.set)
        if self._thread:
            self._thread.join(timeout=3.0)

    def _run_loop(self) -> None:
        asyncio.run(self._serve())

    async def _serve(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop_event = asyncio.Event()
        server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = server.sockets[0]
        self.port = sock.getsockname()[1]
        self._ready.set()
        await self._stop_event.wait()
        server.close()
        await server.wait_closed()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            writer.write(b"220 localhost ESMTP\r\n")
            await writer.drain()
            rcpts: list[str] = []
            while True:
                raw_line = await reader.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                upper = line.upper()
                if upper.startswith(("EHLO", "HELO")):
                    writer.write(b"250-localhost\r\n250 OK\r\n")
                elif upper.startswith("MAIL FROM:"):
                    rcpts.clear()
                    writer.write(b"250 OK\r\n")
                elif upper.startswith("RCPT TO:"):
                    addr = line.split(":", 1)[1].strip().strip("<>")
                    rcpts.append(addr)
                    writer.write(b"250 OK\r\n")
                elif upper == "DATA":
                    writer.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    await writer.drain()
                    data_lines: list[bytes] = []
                    while True:
                        chunk = await reader.readline()
                        if not chunk or chunk in (b".\r\n", b".\n"):
                            break
                        if chunk.startswith(b".."):
                            chunk = chunk[1:]
                        data_lines.append(chunk)
                    raw_msg = b"".join(data_lines)
                    parsed = email.message_from_bytes(raw_msg, policy=email.policy.default)
                    body_text = ""
                    if parsed.is_multipart():
                        for part in parsed.walk():
                            if part.get_content_type() in ("text/plain", "text/html"):
                                body_text += part.get_content() + "\n"
                    else:
                        body_text = str(parsed.get_content())
                    v_m = VERIFY_TOKEN_RE.search(body_text)
                    r_m = RESET_TOKEN_RE.search(body_text)
                    with self._lock:
                        self.messages.append(
                            CapturedEmail(
                                recipient=rcpts[0] if rcpts else str(parsed.get("To", "")),
                                subject=str(parsed.get("Subject", "")),
                                body=body_text,
                                verify_token=v_m.group(1) if v_m else None,
                                reset_token=r_m.group(1) if r_m else None,
                            )
                        )
                    writer.write(b"250 OK\r\n")
                elif upper == "QUIT":
                    writer.write(b"221 Bye\r\n")
                    await writer.drain()
                    break
                else:
                    writer.write(b"250 OK\r\n")
                await writer.drain()
        finally:
            writer.close()


def _self_test() -> None:
    sample = """
2026-11-29T10:00:00Z INFO korgan: --------------------------------------------------------------------------------
[DEV EMAIL DISPATCHED TO CONSOLE]
FROM:    no-reply@korgan.local
TO:      Alice@Example.com
SUBJECT: Verify your email
-------------------------------- TEXT BODY -------------------------------------
Click http://127.0.0.1:8168/verify-email?token=tok_verify_123_ABC to verify.
-------------------------------- HTML BODY -------------------------------------
<a href="http://127.0.0.1:8168/verify-email?token=tok_verify_123_ABC">Verify</a>
--------------------------------------------------------------------------------
"""
    tok = extract_latest_token(sample, recipient="alice@example.com", kind="verify")
    assert tok == "tok_verify_123_ABC", f"unexpected token: {tok}"
    reset_sample = """
[DEV EMAIL DISPATCHED TO CONSOLE]
FROM:    no-reply@korgan.local
TO:      bob@example.com
SUBJECT: Password reset
http://localhost:8168/reset-password?token=rst_XYZ-789
--------------------------------------------------------------------------------
"""
    rtok = extract_latest_token(reset_sample, recipient="bob@example.com", kind="reset")
    assert rtok == "rst_XYZ-789", f"unexpected reset token: {rtok}"
    print("mail_tap.py self-test OK")


if __name__ == "__main__":
    _self_test()
