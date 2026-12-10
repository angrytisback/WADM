"""Isolated WADM subprocess lifecycle manager & log capture for opaque-box E2E tests."""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Mapping

import httpx

from .mail_tap import wait_for_console_token

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_PORT = 8168
DEFAULT_BASE_URL = f"http://127.0.0.1:{DEFAULT_PORT}"
LOCALHOST_BASE_URL = f"http://localhost:{DEFAULT_PORT}"

# First-time setup requires a token; the harness fixes it so tests can complete setup.
E2E_SETUP_TOKEN = os.environ.get("WADM_SETUP_TOKEN", "e2e-setup-token-0123456789")


def resolve_wadm_binary() -> Path:
    """Resolve the compiled `wadm` binary from WADM_BIN or Cargo target dirs."""
    override = os.environ.get("WADM_BIN")
    if override:
        p = Path(override).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"WADM_BIN={p} does not exist or is not a file")
        return p

    for candidate in (
        REPO_ROOT / "target" / "debug" / "wadm",
        REPO_ROOT / "target" / "release" / "wadm",
    ):
        if candidate.is_file():
            return candidate

    which_bin = shutil.which("wadm")
    if which_bin:
        return Path(which_bin)

    raise FileNotFoundError(
        "Compiled wadm binary not found at target/debug/wadm, target/release/wadm, or WADM_BIN. "
        "Run 'cargo build --bin wadm' first."
    )


def is_port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.3)
        return sock.connect_ex((host, port)) == 0


def wait_port_free(host: str, port: int, timeout_secs: float = 8.0) -> None:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if not is_port_in_use(host, port):
            return
        time.sleep(0.1)
    raise RuntimeError(f"Port {host}:{port} remained occupied after {timeout_secs}s")


def default_functional_env(
    data_dir: Path,
    *,
    port: int = DEFAULT_PORT,
    strict_rate_limits: bool = False,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build deterministic environment variables for an isolated WADM E2E process."""
    base_url = f"http://127.0.0.1:{port}"
    localhost_url = f"http://localhost:{port}"

    env = os.environ.copy()
    for stale_key in (
        "DATABASE_URL",
        "REDIS_URL",
        "KORGAN__DATABASE__URL",
        "KORGAN__REDIS__URL",
    ):
        env.pop(stale_key, None)
    for k in list(env.keys()):
        if k.startswith("KORGAN__OAUTH__"):
            env.pop(k, None)

    env.update(
        {
            "WADM_DATA_DIR": str(data_dir),
            "WADM_SETUP_TOKEN": E2E_SETUP_TOKEN,
            "WADM_PORT": str(port),
            # Self-registration is closed by default; the suite registers users over the API.
            "WADM_ALLOW_REGISTRATION": "1",
            "WADM_ALLOWED_ORIGINS": f"{base_url},{localhost_url}",
            "RUST_LOG": os.environ.get("RUST_LOG", "info,korgan=info,wadm=info"),
            "KORGAN__SERVER__ENVIRONMENT": "development",
            "KORGAN__SERVER__PUBLIC_BASE_URL": base_url,
            "KORGAN__SERVER__CORS_ALLOWED_ORIGINS": f"{base_url},{localhost_url}",
            "KORGAN__AUTH__ISSUER": base_url,
            "KORGAN__AUTH__AUDIENCE": "korgan",
            "KORGAN__AUTH__TOKEN_DELIVERY_MODE": "dual",
            "KORGAN__AUTH__WS_GATEWAY_SECRET": "e2e-gateway-secret-0123456789abcdef",
            "KORGAN__MAIL__PROVIDER": "console",
            "KORGAN__HIBP__ENABLED": "false",
            "KORGAN__OAUTH__GOOGLE__ENABLED": "false",
            "KORGAN__OAUTH__GITHUB__ENABLED": "false",
            "KORGAN__OAUTH__APPLE__ENABLED": "false",
            "KORGAN__WEBAUTHN__RP_ID": "localhost",
            "KORGAN__WEBAUTHN__RP_ORIGIN": localhost_url,
            "KORGAN__WORKERS__AUDIT_OUTBOX_POLL_MS": "200",
        }
    )

    if not strict_rate_limits:
        env.update(
            {
                "KORGAN__RATE_LIMIT__ENABLED": "true",
                "KORGAN__RATE_LIMIT__WINDOW_SECS": "60",
                "KORGAN__RATE_LIMIT__GLOBAL_MAX_REQUESTS": "20000",
                "KORGAN__RATE_LIMIT__LOGIN_MAX_REQUESTS": "1000",
                "KORGAN__RATE_LIMIT__REGISTER_MAX_REQUESTS": "1000",
                "KORGAN__RATE_LIMIT__FORGOT_PASSWORD_MAX_REQUESTS": "1000",
                "KORGAN__RATE_LIMIT__MFA_MAX_REQUESTS": "1000",
                "KORGAN__RATE_LIMIT__PASSWORD_CHANGE_MAX_REQUESTS": "1000",
                "KORGAN__RATE_LIMIT__PASSWORD_RESET_MAX_REQUESTS": "1000",
            }
        )
    else:
        env.update(
            {
                "KORGAN__RATE_LIMIT__ENABLED": "true",
                "KORGAN__RATE_LIMIT__WINDOW_SECS": "60",
                "KORGAN__RATE_LIMIT__GLOBAL_MAX_REQUESTS": "600",
                "KORGAN__RATE_LIMIT__LOGIN_MAX_REQUESTS": "10",
                "KORGAN__RATE_LIMIT__REGISTER_MAX_REQUESTS": "5",
                "KORGAN__RATE_LIMIT__FORGOT_PASSWORD_MAX_REQUESTS": "5",
                "KORGAN__RATE_LIMIT__MFA_MAX_REQUESTS": "10",
                "KORGAN__RATE_LIMIT__PASSWORD_CHANGE_MAX_REQUESTS": "10",
                "KORGAN__RATE_LIMIT__PASSWORD_RESET_MAX_REQUESTS": "10",
            }
        )

    if extra_env:
        env.update(extra_env)
    return env


@dataclass
class WadmServer:
    """Handle to either a self-managed `wadm` subprocess or an external `WADM_BASE_URL`."""

    base_url: str
    localhost_url: str
    data_dir: Path | None
    external: bool = False
    strict_rate_limits: bool = False
    extra_env: dict[str, str] = field(default_factory=dict)
    _temp_dir: tempfile.TemporaryDirectory[str] | None = None
    _proc: subprocess.Popen[str] | None = None
    _log_lines: deque[str] = field(default_factory=lambda: deque(maxlen=20000))
    _log_lock: threading.Lock = field(default_factory=threading.Lock)
    _reader_thread: threading.Thread | None = None
    _last_exit_code: int | None = None

    @classmethod
    def attach_external(cls, base_url: str) -> "WadmServer":
        clean = base_url.rstrip("/")
        localhost_url = clean.replace("127.0.0.1", "localhost")
        return cls(
            base_url=clean,
            localhost_url=localhost_url,
            data_dir=Path(os.environ["WADM_DATA_DIR"]) if os.environ.get("WADM_DATA_DIR") else None,
            external=True,
        )

    @classmethod
    def start_isolated(
        cls,
        *,
        port: int = DEFAULT_PORT,
        strict_rate_limits: bool = False,
        data_dir: Path | None = None,
        extra_env: Mapping[str, str] | None = None,
    ) -> "WadmServer":
        temp_dir: tempfile.TemporaryDirectory[str] | None = None
        if data_dir is None:
            temp_dir = tempfile.TemporaryDirectory(prefix="wadm_e2e_data_")
            resolved_dir = Path(temp_dir.name)
        else:
            resolved_dir = data_dir
            resolved_dir.mkdir(parents=True, exist_ok=True)

        srv = cls(
            base_url=f"http://127.0.0.1:{port}",
            localhost_url=f"http://localhost:{port}",
            data_dir=resolved_dir,
            external=False,
            strict_rate_limits=strict_rate_limits,
            extra_env=dict(extra_env or {}),
            _temp_dir=temp_dir,
        )
        try:
            srv.start(port=port)
        except Exception:
            srv.cleanup()
            raise
        return srv

    @contextmanager
    def swap_isolated(
        self,
        *,
        port: int = DEFAULT_PORT,
        strict_rate_limits: bool = False,
        data_dir: Path | None = None,
        extra_env: Mapping[str, str] | None = None,
    ) -> Iterator["WadmServer"]:
        """Atomically stop this server, run against an isolated server, and always restart this server."""
        if self.external:
            raise RuntimeError("Cannot swap an external WADM_BASE_URL server")
        isolated: WadmServer | None = None
        self.stop()
        try:
            isolated = WadmServer.start_isolated(
                port=port,
                strict_rate_limits=strict_rate_limits,
                data_dir=data_dir,
                extra_env=extra_env,
            )
            yield isolated
        finally:
            if isolated is not None:
                isolated.cleanup()
            self.start(port=port)

    def start(self, *, port: int = DEFAULT_PORT, timeout_secs: float = 15.0) -> None:
        if self.external:
            self.wait_ready(timeout_secs=timeout_secs)
            return

        if is_port_in_use("127.0.0.1", port):
            raise RuntimeError(
                f"Cannot start isolated wadm: port 127.0.0.1:{port} is already in use. "
                "Stop the existing server or pass --base-url."
            )

        assert self.data_dir is not None
        binary = resolve_wadm_binary()
        env = default_functional_env(
            self.data_dir,
            port=port,
            strict_rate_limits=self.strict_rate_limits,
            extra_env=self.extra_env,
        )

        self._proc = subprocess.Popen(
            [str(binary)],
            cwd=str(self.data_dir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._last_exit_code = None

        def _pump() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            for line in self._proc.stdout:
                with self._log_lock:
                    self._log_lines.append(line)

        self._reader_thread = threading.Thread(target=_pump, daemon=True)
        self._reader_thread.start()
        self.wait_ready(timeout_secs=timeout_secs)

    def wait_ready(self, *, timeout_secs: float = 15.0) -> None:
        deadline = time.monotonic() + timeout_secs
        last_err: str = ""
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                raise RuntimeError(
                    f"wadm exited prematurely with code {self._proc.returncode}.\n"
                    f"--- Logs ---\n{self.get_logs(tail_lines=80)}"
                )
            try:
                r1 = httpx.get(f"{self.base_url}/api/health", timeout=1.0)
                r2 = httpx.get(f"{self.base_url}/health/ready", timeout=1.0)
                if r1.status_code == 200 and r2.status_code == 200:
                    return
                last_err = f"/api/health={r1.status_code}, /health/ready={r2.status_code}"
            except httpx.HTTPError as exc:
                last_err = str(exc)
            time.sleep(0.15)

        raise TimeoutError(
            f"wadm did not become ready within {timeout_secs}s ({last_err}).\n"
            f"--- Logs ---\n{self.get_logs(tail_lines=80)}"
        )

    def stop(self, *, sig: int = signal.SIGTERM, timeout_secs: float = 8.0) -> int | None:
        if self.external or self._proc is None:
            return None

        if self._proc.poll() is None:
            self._proc.send_signal(sig)
            try:
                self._proc.wait(timeout=timeout_secs)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=3.0)

        code = self._proc.returncode
        self._last_exit_code = code
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=2.0)
        self._proc = None

        # Ensure port 8168 is fully released before returning
        host_port = self.base_url.rsplit(":", 1)[-1]
        if host_port.isdigit():
            wait_port_free("127.0.0.1", int(host_port), timeout_secs=5.0)
        return code

    def restart(self) -> None:
        if self.external:
            raise RuntimeError("Cannot restart an external WADM_BASE_URL server")
        self.stop()
        port_str = self.base_url.rsplit(":", 1)[-1]
        port = int(port_str) if port_str.isdigit() else DEFAULT_PORT
        self.start(port=port)

    def cleanup(self) -> None:
        self.stop()
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None

    def get_logs(self, *, tail_lines: int | None = None) -> str:
        with self._log_lock:
            lines = list(self._log_lines)
        if tail_lines is not None:
            lines = lines[-tail_lines:]
        return "".join(lines)

    def wait_for_email_token(
        self,
        *,
        recipient: str,
        kind: str,
        timeout_secs: float = 8.0,
        skip_tokens: set[str] | None = None,
    ) -> str:
        if self.external:
            log_file = os.environ.get("WADM_E2E_LOG_FILE")
            if log_file and Path(log_file).is_file():
                return wait_for_console_token(
                    lambda: Path(log_file).read_text(encoding="utf-8", errors="replace"),
                    recipient=recipient,
                    kind=kind,
                    timeout_secs=timeout_secs,
                    skip_tokens=skip_tokens,
                )
            raise RuntimeError(
                "External server mode requires WADM_E2E_LOG_FILE pointing to wadm console output "
                "for email token extraction."
            )
        return wait_for_console_token(
            self.get_logs,
            recipient=recipient,
            kind=kind,
            timeout_secs=timeout_secs,
            skip_tokens=skip_tokens,
        )
