"""Structural & cryptographic opaque-box assertion helpers."""

from __future__ import annotations

import base64
import json
import uuid
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

UUIDV7_URN_PREFIX = "urn:uuid:"


def generate_ephemeral_ec_p256_pkcs8_pem() -> str:
    """Generate an ephemeral PKCS#8 P-256 private key PEM (for Apple OAuth startup validation)."""
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def assert_uuid(value: str, *, require_v7: bool = False) -> uuid.UUID:
    parsed = uuid.UUID(value)
    if require_v7:
        assert parsed.version == 7, f"Expected UUIDv7, got version {parsed.version} ({value})"
    return parsed


def assert_problem_details(
    response: httpx.Response,
    *,
    expected_status: int,
    expected_code: str | None = None,
    expected_field: str | None = None,
) -> dict[str, Any]:
    """Validate an RFC 9457 application/problem+json response."""
    assert response.status_code == expected_status, (
        f"Expected HTTP {expected_status}, got {response.status_code}: {response.text}"
    )
    ctype = response.headers.get("content-type", "")
    assert "application/problem+json" in ctype, (
        f"Expected application/problem+json Content-Type, got {ctype!r} (body={response.text[:300]})"
    )
    body = response.json()
    for required_key in ("type", "title", "status", "detail", "instance", "code", "timestamp"):
        assert required_key in body, f"Missing RFC 9457 key {required_key!r} in {body}"
    assert body["status"] == expected_status, f"Body status {body['status']} != HTTP {expected_status}"
    assert isinstance(body["instance"], str) and body["instance"].startswith(UUIDV7_URN_PREFIX), (
        f"Invalid ProblemDetails instance URI: {body['instance']!r}"
    )
    assert_uuid(body["instance"][len(UUIDV7_URN_PREFIX) :])
    if expected_code is not None:
        assert body["code"] == expected_code, (
            f"Expected error code {expected_code!r}, got {body['code']!r} (body={body})"
        )
    if expected_field is not None:
        errors = body.get("errors") or []
        fields = [e.get("field") for e in errors if isinstance(e, dict)]
        assert expected_field in fields, (
            f"Expected field {expected_field!r} in errors={errors} (body={body})"
        )
    return body


def assert_security_headers(response: httpx.Response) -> None:
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"


def assert_ratelimit_headers(response: httpx.Response, *, expect_exhausted: bool = False) -> None:
    for header in ("ratelimit-limit", "ratelimit-remaining", "ratelimit-reset"):
        assert header in response.headers, f"Missing {header} in headers: {dict(response.headers)}"
        int(response.headers[header])
    if expect_exhausted:
        assert response.headers["ratelimit-remaining"] == "0"
        assert "retry-after" in response.headers
        assert int(response.headers["retry-after"]) >= 1


def b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def verify_jwt_with_jwks(token: str, jwks: dict[str, Any], *, issuer: str | None = None, audience: str | None = None) -> dict[str, Any]:
    """Cryptographically verify an EdDSA JWT against a JWKS document."""
    header = jwt.get_unverified_header(token)
    assert header.get("alg") == "EdDSA", f"Expected EdDSA JWT header, got {header}"
    kid = header.get("kid")
    keys = jwks.get("keys", [])
    assert keys, f"JWKS contains no keys: {jwks}"
    matching = [k for k in keys if (kid is None or k.get("kid") == kid)]
    assert matching, f"No JWKS key matched kid={kid!r} in {keys}"
    jwk = matching[0]
    assert jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519"
    pub_bytes = b64url_decode(jwk["x"])
    pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
    options = {"verify_aud": audience is not None, "verify_iss": issuer is not None}
    claims = jwt.decode(
        token,
        key=pub_key,
        algorithms=["EdDSA"],
        issuer=issuer,
        audience=audience,
        options=options,
    )
    return claims


def forge_eddsa_jwt(claims: dict[str, Any], *, kid: str = "forged-key-1") -> str:
    """Sign a JWT with a fresh unknown Ed25519 key for negative auth tests."""
    priv = Ed25519PrivateKey.generate()
    return jwt.encode(claims, key=priv, algorithm="EdDSA", headers={"kid": kid})


def forge_hs256_jwt(claims: dict[str, Any], secret: str = "wrong-hs256-secret") -> str:
    return jwt.encode(claims, key=secret, algorithm="HS256")


def forge_alg_none_jwt(claims: dict[str, Any]) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pld}."


def _self_test() -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    raw_pub = pub.public_bytes_raw()
    x_b64 = base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode()
    jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": x_b64}]}
    tok = jwt.encode({"sub": "u1", "iss": "http://localhost:8168", "aud": "korgan"}, priv, algorithm="EdDSA", headers={"kid": "k1"})
    claims = verify_jwt_with_jwks(tok, jwks, issuer="http://localhost:8168", audience="korgan")
    assert claims["sub"] == "u1"
    forged = forge_eddsa_jwt({"sub": "u1"})
    assert forged.count(".") == 2
    assert forge_alg_none_jwt({"sub": "u1"}).endswith(".")
    pem = generate_ephemeral_ec_p256_pkcs8_pem()
    assert pem.startswith("-----BEGIN PRIVATE KEY-----") and "-----END PRIVATE KEY-----" in pem
    print("assertions.py self-test OK")


if __name__ == "__main__":
    _self_test()
