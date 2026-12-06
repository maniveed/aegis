"""Cryptographic JWT abuse, JWKS key-rotation, and API-key timing/format unit tests."""

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from aegis.core.api_keys import extract_api_key_prefix, generate_api_key, verify_api_key_digest
from aegis.core.config import Settings
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.jwks import JwkCache
from aegis.main import create_app


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_json(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(encoded).rstrip(b"=").decode("ascii")


def _generate_rsa_jwk_pair(kid: str) -> tuple[rsa.RSAPrivateKey, dict[str, Any], bytes]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    jwk_dict: dict[str, Any] = {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": _b64url_uint(public_numbers.n),
        "e": _b64url_uint(public_numbers.e),
    }
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, jwk_dict, public_pem


def _sign_rs256(
    private_key: rsa.RSAPrivateKey,
    *,
    kid: str,
    claims: dict[str, Any],
) -> str:
    return jwt.encode(
        claims,
        key=private_key,
        algorithm="RS256",
        headers={"kid": kid},
    )


def _sign_hs256_confused(
    claims: dict[str, Any],
    *,
    secret_bytes: bytes,
    kid: str,
) -> str:
    header_b64 = _b64url_json({"alg": "HS256", "typ": "JWT", "kid": kid})
    payload_b64 = _b64url_json(claims)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def _base_claims(
    *,
    issuer: str = "http://idp.test/realms/aegis",
    audience: str = "aegis-api",
    exp_offset_s: int = 300,
    nbf_offset_s: int = -5,
    tid: str | None = "orbit",
    roles: list[str] | None = None,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": "user-123",
        "iss": issuer,
        "aud": audience,
        "exp": int((now + timedelta(seconds=exp_offset_s)).timestamp()),
        "nbf": int((now + timedelta(seconds=nbf_offset_s)).timestamp()),
        "iat": int(now.timestamp()),
        "roles": ["member"] if roles is None else roles,
    }
    if tid is not None:
        payload["tid"] = tid
    return payload


async def test_jwt_abuse_cases_return_401_or_403_with_no_detail_leakage() -> None:
    """Verify expired, wrong aud/iss, alg=none, HS256 key confusion, and unknown kid fail closed."""
    priv1, jwk1, pub_pem1 = _generate_rsa_jwk_pair("kid-1")
    jwks_fetches = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal jwks_fetches
        jwks_fetches += 1
        return httpx.Response(200, json={"keys": [jwk1]})

    jwks_url = "http://idp.test/realms/aegis/certs"
    jwk_cache = JwkCache(
        jwks_url=jwks_url,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    settings = Settings(
        env="ci",
        oidc_issuer="http://idp.test/realms/aegis",
        oidc_jwks_url=jwks_url,
        oidc_audience="aegis-api",
        verify_db_role_on_startup=False,
    )
    app = create_app(settings, jwk_cache=jwk_cache)

    # 1. Expired beyond 30s clock skew
    expired_jwt = _sign_rs256(priv1, kid="kid-1", claims=_base_claims(exp_offset_s=-60))
    # 2. Wrong audience
    wrong_aud_jwt = _sign_rs256(priv1, kid="kid-1", claims=_base_claims(audience="evil-client"))
    # 3. Wrong issuer
    wrong_iss_jwt = _sign_rs256(
        priv1,
        kid="kid-1",
        claims=_base_claims(issuer="http://evil.example/realms/aegis"),
    )
    # 4. alg=none unsigned JWT
    alg_none_header = _b64url_json({"alg": "none", "typ": "JWT", "kid": "kid-1"})
    alg_none_jwt = f"{alg_none_header}.{_b64url_json(_base_claims())}."
    # 5. HS256 signed using the public RSA PEM key (algorithm confusion attack)
    hs256_confused = _sign_hs256_confused(
        _base_claims(),
        secret_bytes=pub_pem1,
        kid="kid-1",
    )
    # 6. Unknown kid (triggers bounded forced JWKS refresh)
    unknown_kid_jwt = _sign_rs256(priv1, kid="kid-unknown", claims=_base_claims())
    # 7. Immature nbf beyond 30s skew
    immature_jwt = _sign_rs256(priv1, kid="kid-1", claims=_base_claims(nbf_offset_s=120))
    # 8. Missing tid claim
    missing_tid_jwt = _sign_rs256(priv1, kid="kid-1", claims=_base_claims(tid=None))
    # 9. Valid signature but unrecognized role
    bad_role_jwt = _sign_rs256(priv1, kid="kid-1", claims=_base_claims(roles=["super_root"]))

    cases = [
        ("expired", expired_jwt, 401, ErrorCode.UNAUTHORIZED),
        ("wrong_aud", wrong_aud_jwt, 401, ErrorCode.UNAUTHORIZED),
        ("wrong_iss", wrong_iss_jwt, 401, ErrorCode.UNAUTHORIZED),
        ("alg_none", alg_none_jwt, 401, ErrorCode.UNAUTHORIZED),
        ("hs256_confusion", hs256_confused, 401, ErrorCode.UNAUTHORIZED),
        ("unknown_kid", unknown_kid_jwt, 401, ErrorCode.UNAUTHORIZED),
        ("immature_nbf", immature_jwt, 401, ErrorCode.UNAUTHORIZED),
        ("missing_tid", missing_tid_jwt, 401, ErrorCode.UNAUTHORIZED),
        ("unknown_role", bad_role_jwt, 403, ErrorCode.FORBIDDEN),
    ]

    forbidden_leak_terms = (
        "expired",
        "audience",
        "issuer",
        "hs256",
        "kid",
        "nbf",
        "tid",
        "super_root",
    )

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        missing_auth = await client.get("/v1/me")
        assert missing_auth.status_code == 401

        seen_401_shapes: set[tuple[str, str, str]] = set()
        for label, token, expected_status, expected_code in cases:
            resp = await client.get("/v1/me", headers={"Authorization": f"Bearer {token}"})
            assert resp.status_code == expected_status, f"{label} returned {resp.status_code}"
            assert resp.headers["content-type"].startswith("application/problem+json")
            body = resp.json()
            assert body["code"] == expected_code
            if expected_status == 401:
                seen_401_shapes.add((body["title"], body["detail"], body["code"]))
            lower_text = resp.text.lower()
            for term in forbidden_leak_terms:
                assert term not in lower_text, f"{label} leaked detail term '{term}'"

        assert len(seen_401_shapes) == 1, f"401 responses differed: {seen_401_shapes}"

    # unknown_kid triggered a forced refresh once; cache stayed bounded.
    assert jwks_fetches == 2


async def test_jwks_rotation_refreshes_on_unknown_kid_and_throttles_flood() -> None:
    """Unknown kid forces JWKS refresh once when key rotates and respects cooldown on spam."""
    _, jwk1, _ = _generate_rsa_jwk_pair("kid-1")
    _, jwk2, _ = _generate_rsa_jwk_pair("kid-2")
    active_keys = [jwk1]
    fetch_count = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal fetch_count
        fetch_count += 1
        return httpx.Response(200, json={"keys": active_keys})

    cache = JwkCache(
        jwks_url="http://idp.test/certs",
        cache_ttl_seconds=300,
        force_refresh_cooldown_seconds=60,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    k1 = await cache.get_signing_key("kid-1")
    assert k1.key_id == "kid-1"
    assert fetch_count == 1

    # Rotate keys on IdP: kid-2 now published, cache force-refreshes once to resolve it.
    active_keys = [jwk1, jwk2]
    k2 = await cache.get_signing_key("kid-2")
    assert k2.key_id == "kid-2"
    assert fetch_count == 2

    # Repeated bogus kid lookups trigger one refresh, then cooldown blocks JWKS flood.
    with pytest.raises(AegisError):
        await cache.get_signing_key("bogus-1")
    assert fetch_count == 3

    with pytest.raises(AegisError):
        await cache.get_signing_key("bogus-2")
    assert fetch_count == 3


def test_api_key_generation_and_hmac_verification() -> None:
    """API keys carry visible ae_live prefix and verify only against matching key + pepper."""
    pepper = "test-pepper-secret"
    plaintext, prefix, digest = generate_api_key(pepper)

    assert prefix.startswith("ae_live_")
    assert plaintext.startswith(f"{prefix}_")
    assert extract_api_key_prefix(plaintext) == prefix
    assert extract_api_key_prefix("not-an-api-key") is None
    assert verify_api_key_digest(plaintext, digest, pepper) is True
    assert verify_api_key_digest(plaintext + "x", digest, pepper) is False
    assert verify_api_key_digest(plaintext, digest, "wrong-pepper") is False
