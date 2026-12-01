"""Pure-stdlib RFC 6238 TOTP generator (no external pyotp dependency)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time


def generate_totp(
    secret_b32: str,
    *,
    timestamp: float | None = None,
    step_secs: int = 30,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    """Compute an RFC 6238 TOTP code from a Base32-encoded secret."""
    normalized = secret_b32.strip().replace(" ", "").upper()
    pad_len = (-len(normalized)) % 8
    normalized += "=" * pad_len
    key = base64.b32decode(normalized, casefold=True)

    now = time.time() if timestamp is None else timestamp
    counter = int(now // step_secs)
    msg = struct.pack(">Q", counter)

    alg = algorithm.lower()
    if alg == "sha1":
        digest_mod = hashlib.sha1
    elif alg == "sha256":
        digest_mod = hashlib.sha256
    elif alg == "sha512":
        digest_mod = hashlib.sha512
    else:
        raise ValueError(f"Unsupported TOTP hash algorithm: {algorithm}")

    mac = hmac.new(key, msg, digest_mod).digest()
    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    otp = binary % (10**digits)
    return f"{otp:0{digits}d}"


def _self_test() -> None:
    # RFC 6238 Appendix B test vector: ASCII "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    secret = base64.b32encode(b"12345678901234567890").decode("ascii")
    assert generate_totp(secret, timestamp=59, digits=8, algorithm="sha1") == "94287082"
    assert generate_totp(secret, timestamp=1111111109, digits=8, algorithm="sha1") == "07081804"
    sha256_secret = base64.b32encode(b"12345678901234567890123456789012").decode("ascii")
    assert generate_totp(sha256_secret, timestamp=59, digits=8, algorithm="sha256") == "46119246"
    # Verify 6-digit default works cleanly on current time
    code = generate_totp("JBSWY3DPEHPK3PXP")
    assert len(code) == 6 and code.isdigit()
    print("totp.py self-test OK")


if __name__ == "__main__":
    _self_test()
