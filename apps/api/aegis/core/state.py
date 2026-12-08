"""Typed application state container attached to FastAPI app.state.aegis."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from redis.asyncio import Redis
    from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

    from aegis.audit.worm import WormAnchorStore
    from aegis.core.auth import ApiKeyAuthCache
    from aegis.core.config import Settings
    from aegis.core.crypto import KeyProvider
    from aegis.core.events import TenantEventBus
    from aegis.core.jwks import JwkCache
    from aegis.core.metrics import MetricsRegistry
    from aegis.core.rate_limit import RateLimiter
    from aegis.core.telemetry import TelemetryHandle
    from aegis.guard.service import GuardrailEngine
    from aegis.llm.fair_queue import BulkheadPool, WeightedFairScheduler
    from aegis.llm.router import LLMRouter
    from aegis.privacy.service import PiiEngine

DependencyProbe = Callable[[], Awaitable[None]]


@dataclass(slots=True)
class AppState:
    """Shared long-lived handles initialized and closed by FastAPI lifespan."""

    settings: Settings
    db_engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    platform_engine: AsyncEngine
    platform_session_factory: async_sessionmaker[AsyncSession]
    key_provider: KeyProvider
    llm_router: LLMRouter
    pii_engine: PiiEngine
    guardrail_engine: GuardrailEngine
    redis: Redis
    jwk_cache: JwkCache
    postgres_probe: DependencyProbe
    redis_probe: DependencyProbe
    metrics: MetricsRegistry
    telemetry: TelemetryHandle
    event_bus: TenantEventBus
    rate_limiter: RateLimiter
    wfq_scheduler: WeightedFairScheduler
    llm_bulkhead: BulkheadPool
    ingest_bulkhead: BulkheadPool
    db_bulkhead: BulkheadPool
    worm_store: WormAnchorStore
    api_key_cache: ApiKeyAuthCache = field(default_factory=lambda: _build_api_key_cache())


def _build_api_key_cache() -> ApiKeyAuthCache:
    from aegis.core.auth import ApiKeyAuthCache

    return ApiKeyAuthCache()
