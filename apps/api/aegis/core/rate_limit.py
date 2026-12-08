"""Atomic Redis Lua token-bucket rate limiter with per-process fallback on Redis outage."""

import asyncio
import math
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, cast
from uuid import UUID

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegis.core.config import Settings
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.metrics import MetricsRegistry
from aegis.core.tenancy import tenant_session_scope
from aegis.db.models import TenantRateLimit

_MULTI_BUCKET_LUA = """
local count = tonumber(ARGV[1])
local now_ms = tonumber(ARGV[2])
local ttl_sec = tonumber(ARGV[3])

local tokens_out = {}
local ts_out = {}

for i = 1, count do
    local base = 3 + (i - 1) * 3
    local capacity = tonumber(ARGV[base + 1])
    local refill_per_ms = tonumber(ARGV[base + 2])
    local cost = tonumber(ARGV[base + 3])

    local vals = redis.call('HMGET', KEYS[i], 'tokens', 'ts')
    local tokens = tonumber(vals[1])
    local last_ts = tonumber(vals[2])
    if tokens == nil then
        tokens = capacity
        last_ts = now_ms
    else
        local elapsed = math.max(0, now_ms - last_ts)
        tokens = math.min(capacity, tokens + elapsed * refill_per_ms)
        last_ts = now_ms
    end

    if tokens < cost then
        local deficit = cost - tokens
        local retry_ms = 60000
        if refill_per_ms > 0 then
            retry_ms = math.ceil(deficit / refill_per_ms)
        end
        return {0, i, math.floor(tokens), retry_ms}
    end
    tokens_out[i] = tokens - cost
    ts_out[i] = last_ts
end

local min_rem = math.floor(tokens_out[1])
for i = 1, count do
    redis.call('HSET', KEYS[i], 'tokens', tostring(tokens_out[i]), 'ts', tostring(ts_out[i]))
    redis.call('EXPIRE', KEYS[i], ttl_sec)
    local rem = math.floor(tokens_out[i])
    if rem < min_rem then
        min_rem = rem
    end
end
return {1, 0, min_rem, 0}
"""


@dataclass(frozen=True, slots=True)
class BucketSpec:
    """Definition of one token-bucket dimension checked atomically."""

    key: str
    limit_kind: str
    capacity: float
    refill_per_minute: float
    cost: float


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Outcome from consuming across tenant, user, and API-key token buckets."""

    allowed: bool
    limit_kind: str
    remaining: int
    retry_after_seconds: int
    using_fallback: bool


@dataclass(frozen=True, slots=True)
class TenantQuotaProfile:
    """Resolved tenant RPM/TPM/burst/WFQ concurrency policy cached briefly at ingress."""

    rpm_limit: int
    tpm_limit: int
    burst_multiplier: float
    wfq_weight: int
    concurrent_llm_limit: int


class _LocalTokenBuckets:
    """Thread-safe in-process token buckets engaged strictly when Redis is unreachable."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def consume(self, specs: Sequence[BucketSpec], *, now_ms: float) -> RateLimitDecision:
        """Atomically evaluate and debit all specs under a single process lock."""
        with self._lock:
            next_vals: dict[str, tuple[float, float]] = {}
            min_remaining = 10**9

            for spec in specs:
                cur_tokens, last_ts = self._buckets.get(spec.key, (spec.capacity, now_ms))
                elapsed_ms = max(0.0, now_ms - last_ts)
                refill_per_ms = spec.refill_per_minute / 60_000.0
                replenished = min(spec.capacity, cur_tokens + elapsed_ms * refill_per_ms)
                if replenished < spec.cost:
                    deficit = spec.cost - replenished
                    retry_ms = math.ceil(deficit / refill_per_ms) if refill_per_ms > 0.0 else 60_000
                    return RateLimitDecision(
                        allowed=False,
                        limit_kind=spec.limit_kind,
                        remaining=max(0, math.floor(replenished)),
                        retry_after_seconds=max(1, math.ceil(retry_ms / 1000.0)),
                        using_fallback=True,
                    )
                after = replenished - spec.cost
                next_vals[spec.key] = (after, now_ms)
                min_remaining = min(min_remaining, math.floor(after))

            self._buckets.update(next_vals)
            return RateLimitDecision(
                allowed=True,
                limit_kind="ok",
                remaining=max(0, min_remaining),
                retry_after_seconds=0,
                using_fallback=True,
            )


class RateLimiter:
    """Atomic Redis Lua RPM/TPM token bucket with automatic local fallback under outages."""

    def __init__(
        self,
        *,
        redis: Redis | None = None,
        enabled: bool = True,
        burst_multiplier: float = 1.5,
        local_fallback_factor: float = 0.5,
        quota_cache_ttl_seconds: float = 5.0,
        metrics: MetricsRegistry | None = None,
    ) -> None:
        """Configure shared Redis script, short-TTL quota cache, and fallback scaling."""
        self._redis = redis
        self._enabled = enabled
        self._burst_multiplier = max(1.0, burst_multiplier)
        self._local_fallback_factor = max(0.05, min(1.0, local_fallback_factor))
        self._quota_ttl = max(0.1, quota_cache_ttl_seconds)
        self._quota_cache: dict[UUID, tuple[float, TenantQuotaProfile]] = {}
        self._quota_inflight: dict[UUID, asyncio.Future[TenantQuotaProfile]] = {}
        self._metrics = metrics
        self._local = _LocalTokenBuckets()
        self._script: Any = redis.register_script(_MULTI_BUCKET_LUA) if redis is not None else None

    def get_cached_quota(self, tenant_id: UUID) -> TenantQuotaProfile | None:
        """Return unexpired per-tenant quota profile from process cache if available."""
        entry = self._quota_cache.get(tenant_id)
        if entry is None:
            return None
        expires_at, profile = entry
        if time.monotonic() > expires_at:
            self._quota_cache.pop(tenant_id, None)
            return None
        return profile

    def set_cached_quota(self, tenant_id: UUID, profile: TenantQuotaProfile) -> None:
        """Cache a resolved TenantQuotaProfile briefly to keep 429 floods off DB pools."""
        self._quota_cache[tenant_id] = (time.monotonic() + self._quota_ttl, profile)

    def invalidate_tenant(self, tenant_id: UUID) -> None:
        """Drop any cached quota profile for tenant_id immediately after config mutation."""
        self._quota_cache.pop(tenant_id, None)

    def get_inflight_quota(self, tenant_id: UUID) -> asyncio.Future[TenantQuotaProfile] | None:
        """Return an in-flight quota resolution future for singleflight coalescing."""
        return self._quota_inflight.get(tenant_id)

    def set_inflight_quota(
        self, tenant_id: UUID, future: asyncio.Future[TenantQuotaProfile]
    ) -> None:
        """Register an in-flight quota lookup future for tenant_id."""
        self._quota_inflight[tenant_id] = future

    def clear_inflight_quota(self, tenant_id: UUID) -> None:
        """Remove finished in-flight quota future for tenant_id."""
        self._quota_inflight.pop(tenant_id, None)

    def attach_redis(self, redis: Redis | None) -> None:
        """Bind or swap async Redis client after initialization."""
        self._redis = redis
        self._script = redis.register_script(_MULTI_BUCKET_LUA) if redis is not None else None

    def build_specs(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID | None,
        api_key_id: UUID | None,
        tenant_rpm: int,
        user_rpm: int,
        api_key_rpm: int,
        tenant_tpm: int,
        user_tpm: int,
        api_key_tpm: int,
        estimated_tokens: int,
        burst_multiplier: float | None = None,
    ) -> list[BucketSpec]:
        """Build RPM and TPM BucketSpec entries scoped by tenant, user, and API key."""
        burst = max(1.0, burst_multiplier or self._burst_multiplier)
        tok_cost = float(max(1, estimated_tokens))
        specs: list[BucketSpec] = [
            BucketSpec(
                key=f"aegis:rl:rpm:tenant:{tenant_id}",
                limit_kind="tenant_rpm",
                capacity=float(tenant_rpm) * burst,
                refill_per_minute=float(tenant_rpm),
                cost=1.0,
            ),
            BucketSpec(
                key=f"aegis:rl:tpm:tenant:{tenant_id}",
                limit_kind="tenant_tpm",
                capacity=float(tenant_tpm) * burst,
                refill_per_minute=float(tenant_tpm),
                cost=tok_cost,
            ),
        ]
        if user_id is not None:
            specs.append(
                BucketSpec(
                    key=f"aegis:rl:rpm:user:{tenant_id}:{user_id}",
                    limit_kind="user_rpm",
                    capacity=float(user_rpm) * burst,
                    refill_per_minute=float(user_rpm),
                    cost=1.0,
                )
            )
            specs.append(
                BucketSpec(
                    key=f"aegis:rl:tpm:user:{tenant_id}:{user_id}",
                    limit_kind="user_tpm",
                    capacity=float(user_tpm) * burst,
                    refill_per_minute=float(user_tpm),
                    cost=tok_cost,
                )
            )
        if api_key_id is not None:
            specs.append(
                BucketSpec(
                    key=f"aegis:rl:rpm:apikey:{tenant_id}:{api_key_id}",
                    limit_kind="api_key_rpm",
                    capacity=float(api_key_rpm) * burst,
                    refill_per_minute=float(api_key_rpm),
                    cost=1.0,
                )
            )
            specs.append(
                BucketSpec(
                    key=f"aegis:rl:tpm:apikey:{tenant_id}:{api_key_id}",
                    limit_kind="api_key_tpm",
                    capacity=float(api_key_tpm) * burst,
                    refill_per_minute=float(api_key_tpm),
                    cost=tok_cost,
                )
            )
        return specs

    async def check_and_consume(
        self,
        *,
        tenant_id: UUID,
        specs: Sequence[BucketSpec],
    ) -> RateLimitDecision:
        """Execute atomic Redis Lua token check or degrade safely to local buckets."""
        if not self._enabled or not specs:
            return RateLimitDecision(
                allowed=True,
                limit_kind="disabled",
                remaining=999_999,
                retry_after_seconds=0,
                using_fallback=False,
            )

        now_ms = int(time.time() * 1000)
        if self._script is not None:
            keys = [spec.key for spec in specs]
            args: list[str] = [str(len(specs)), str(now_ms), "180"]
            for spec in specs:
                refill_per_ms = spec.refill_per_minute / 60_000.0
                args.extend(
                    [
                        f"{spec.capacity:.6f}",
                        f"{refill_per_ms:.9f}",
                        f"{spec.cost:.6f}",
                    ]
                )
            try:
                raw_res = cast(
                    Sequence[int],
                    await asyncio.wait_for(self._script(keys=keys, args=args), timeout=0.8),
                )
                if self._metrics is not None:
                    self._metrics.limiter_fallback_active.set(0.0)
                allowed_flag = int(raw_res[0]) == 1
                failed_idx = int(raw_res[1])
                remaining = max(0, int(raw_res[2]))
                retry_ms = max(0, int(raw_res[3]))
                limit_kind = (
                    specs[failed_idx - 1].limit_kind
                    if not allowed_flag and 1 <= failed_idx <= len(specs)
                    else "ok"
                )
                decision = RateLimitDecision(
                    allowed=allowed_flag,
                    limit_kind=limit_kind,
                    remaining=remaining,
                    retry_after_seconds=max(1, math.ceil(retry_ms / 1000.0))
                    if not allowed_flag
                    else 0,
                    using_fallback=False,
                )
                if not decision.allowed and self._metrics is not None:
                    self._metrics.record_limiter_rejection(
                        tenant_id=tenant_id,
                        limit_kind=decision.limit_kind,
                    )
                return decision
            except (RedisError, TimeoutError, OSError):
                if self._metrics is not None:
                    self._metrics.limiter_fallback_active.set(1.0)

        scaled_specs = [
            BucketSpec(
                key=f"local:{spec.key}",
                limit_kind=spec.limit_kind,
                capacity=max(1.0, spec.capacity * self._local_fallback_factor),
                refill_per_minute=max(1.0, spec.refill_per_minute * self._local_fallback_factor),
                cost=spec.cost,
            )
            for spec in specs
        ]
        if self._metrics is not None:
            self._metrics.limiter_fallback_active.set(1.0)
        decision = self._local.consume(scaled_specs, now_ms=float(now_ms))
        if not decision.allowed and self._metrics is not None:
            self._metrics.record_limiter_rejection(
                tenant_id=tenant_id,
                limit_kind=f"{decision.limit_kind}_fallback",
            )
        return decision

    async def enforce(
        self,
        *,
        tenant_id: UUID,
        specs: Sequence[BucketSpec],
    ) -> RateLimitDecision:
        """Enforce specs and raise RFC 9457 429 RATE_LIMITED with Retry-After on rejection."""
        decision = await self.check_and_consume(tenant_id=tenant_id, specs=specs)
        if not decision.allowed:
            raise AegisError(
                status_code=429,
                code=ErrorCode.RATE_LIMITED,
                title="Rate limit exceeded",
                detail=f"Quota exceeded on {decision.limit_kind}; retry later.",
                reason_codes=[decision.limit_kind],
                headers={
                    "Retry-After": str(decision.retry_after_seconds),
                    "X-RateLimit-Remaining": str(decision.remaining),
                    "X-RateLimit-Scope": decision.limit_kind,
                },
            )
        return decision


async def resolve_tenant_quota_profile(
    *,
    limiter: RateLimiter,
    settings: Settings,
    tenant_id: UUID,
    session: AsyncSession | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> TenantQuotaProfile:
    """Resolve tenant quotas via short-TTL ingress cache, singleflight, or RLS DB read."""
    cached = limiter.get_cached_quota(tenant_id)
    if cached is not None:
        return cached

    inflight = limiter.get_inflight_quota(tenant_id)
    if inflight is not None:
        return await asyncio.shield(inflight)

    loop = asyncio.get_running_loop()
    future: asyncio.Future[TenantQuotaProfile] = loop.create_future()
    limiter.set_inflight_quota(tenant_id, future)
    try:
        row: TenantRateLimit | None = None
        if session is not None:
            row = (
                await session.execute(
                    select(TenantRateLimit).where(TenantRateLimit.tenant_id == tenant_id).limit(1)
                )
            ).scalar_one_or_none()
        elif session_factory is not None:
            async with tenant_session_scope(session_factory, tenant_id=tenant_id) as lookup_sess:
                row = (
                    await lookup_sess.execute(
                        select(TenantRateLimit)
                        .where(TenantRateLimit.tenant_id == tenant_id)
                        .limit(1)
                    )
                ).scalar_one_or_none()

        profile = TenantQuotaProfile(
            rpm_limit=int(row.rpm_limit) if row is not None else settings.rate_limit_tenant_rpm,
            tpm_limit=int(row.tpm_limit) if row is not None else settings.rate_limit_tenant_tpm,
            burst_multiplier=(
                max(1.0, float(row.burst_pct) / 100.0)
                if row is not None
                else settings.rate_limit_burst_multiplier
            ),
            wfq_weight=int(row.wfq_weight) if row is not None else 100,
            concurrent_llm_limit=(
                int(row.concurrent_llm_limit)
                if row is not None
                else settings.llm_bulkhead_max_concurrency
            ),
        )
        limiter.set_cached_quota(tenant_id, profile)
        if not future.done():
            future.set_result(profile)
        return profile
    except BaseException as exc:
        if not future.done():
            future.set_exception(exc)
        raise
    finally:
        limiter.clear_inflight_quota(tenant_id)


async def enforce_tenant_rate_limits_with_quota(
    *,
    session: AsyncSession | None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    limiter: RateLimiter,
    settings: Settings,
    tenant_id: UUID,
    user_id: UUID | None,
    api_key_id: UUID | None,
    estimated_tokens: int = 16,
) -> tuple[RateLimitDecision, TenantQuotaProfile]:
    """Enforce RPM/TPM token buckets using cached/RLS quota and return (decision, profile)."""
    profile = await resolve_tenant_quota_profile(
        limiter=limiter,
        settings=settings,
        tenant_id=tenant_id,
        session=session,
        session_factory=session_factory,
    )
    specs = limiter.build_specs(
        tenant_id=tenant_id,
        user_id=user_id,
        api_key_id=api_key_id,
        tenant_rpm=profile.rpm_limit,
        user_rpm=min(profile.rpm_limit, settings.rate_limit_user_rpm),
        api_key_rpm=min(profile.rpm_limit, settings.rate_limit_api_key_rpm),
        tenant_tpm=profile.tpm_limit,
        user_tpm=min(profile.tpm_limit, settings.rate_limit_user_tpm),
        api_key_tpm=min(profile.tpm_limit, settings.rate_limit_api_key_tpm),
        estimated_tokens=estimated_tokens,
        burst_multiplier=profile.burst_multiplier,
    )
    decision = await limiter.enforce(tenant_id=tenant_id, specs=specs)
    return decision, profile


async def enforce_tenant_rate_limits(
    *,
    session: AsyncSession,
    limiter: RateLimiter,
    settings: Settings,
    tenant_id: UUID,
    user_id: UUID | None,
    api_key_id: UUID | None,
    estimated_tokens: int = 16,
) -> tuple[RateLimitDecision, int]:
    """Load tenant override quotas under RLS, enforce RPM/TPM, and return (decision, wfq_weight)."""
    decision, profile = await enforce_tenant_rate_limits_with_quota(
        session=session,
        limiter=limiter,
        settings=settings,
        tenant_id=tenant_id,
        user_id=user_id,
        api_key_id=api_key_id,
        estimated_tokens=estimated_tokens,
    )
    return decision, profile.wfq_weight
