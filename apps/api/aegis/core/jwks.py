"""Asynchronous JWKS key cache with single-flight refresh and unknown-kid rotation."""

import asyncio
import time
from typing import Any

import httpx
import jwt

from aegis.core.breaker import CircuitBreaker
from aegis.core.errors import AegisError, ErrorCode


class JwkCache:
    """Thread- and coroutine-safe OIDC JWKS cache supporting rotation and circuit breaking."""

    def __init__(
        self,
        *,
        jwks_url: str,
        cache_ttl_seconds: int = 300,
        force_refresh_cooldown_seconds: int = 10,
        http_timeout_seconds: float = 5.0,
        http_client: httpx.AsyncClient | None = None,
        circuit_failure_threshold: int = 3,
        circuit_recovery_seconds: float = 30.0,
    ) -> None:
        """Initialize cache configuration, optional injected AsyncClient, and breaker."""
        self._jwks_url = jwks_url
        self._cache_ttl_seconds = cache_ttl_seconds
        self._force_refresh_cooldown_seconds = force_refresh_cooldown_seconds
        self._http_timeout_seconds = http_timeout_seconds
        self._external_client = http_client
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at: float | None = None
        self._last_forced_refresh_at: float | None = None
        self._lock = asyncio.Lock()
        self._breaker = CircuitBreaker(
            failure_threshold=circuit_failure_threshold,
            recovery_seconds=circuit_recovery_seconds,
        )

    def _is_expired(self, now: float) -> bool:
        return (
            not self._keys
            or self._fetched_at is None
            or (now - self._fetched_at) >= self._cache_ttl_seconds
        )

    async def _fetch_jwks(self) -> dict[str, jwt.PyJWK]:
        if self._external_client is not None:
            response = await self._external_client.get(
                self._jwks_url,
                timeout=self._http_timeout_seconds,
            )
        else:
            async with httpx.AsyncClient(timeout=self._http_timeout_seconds) as client:
                response = await client.get(self._jwks_url)
        response.raise_for_status()
        payload: dict[str, Any] = response.json()
        jwk_set = jwt.PyJWKSet.from_dict(payload)
        return {
            key.key_id: key for key in jwk_set.keys if isinstance(key.key_id, str) and key.key_id
        }

    async def get_signing_key(self, kid: str) -> jwt.PyJWK:
        """Return signing JWK for kid, forcing one bounded refresh on cache miss."""
        now = time.monotonic()
        if not self._is_expired(now) and kid in self._keys:
            return self._keys[kid]

        async with self._lock:
            now = time.monotonic()
            if not self._is_expired(now) and kid in self._keys:
                return self._keys[kid]

            can_force_refresh = (
                self._last_forced_refresh_at is None
                or (now - self._last_forced_refresh_at) >= self._force_refresh_cooldown_seconds
            )
            if self._is_expired(now) or can_force_refresh:
                if not self._breaker.allow_request():
                    raise AegisError(
                        status_code=401,
                        code=ErrorCode.UNAUTHORIZED,
                        title="Authentication failed",
                        detail="Authentication credentials could not be verified.",
                    )
                try:
                    refreshed = await self._fetch_jwks()
                    self._breaker.record_success()
                except (httpx.HTTPError, jwt.PyJWKSetError, jwt.PyJWKError, ValueError) as exc:
                    self._breaker.record_failure()
                    raise AegisError(
                        status_code=401,
                        code=ErrorCode.UNAUTHORIZED,
                        title="Authentication failed",
                        detail="Authentication credentials could not be verified.",
                    ) from exc
                self._keys = refreshed
                fetched_now = time.monotonic()
                self._fetched_at = fetched_now
                if kid not in self._keys:
                    self._last_forced_refresh_at = fetched_now

            resolved = self._keys.get(kid)
            if resolved is None:
                raise AegisError(
                    status_code=401,
                    code=ErrorCode.UNAUTHORIZED,
                    title="Authentication failed",
                    detail="Authentication credentials could not be verified.",
                )
            return resolved
