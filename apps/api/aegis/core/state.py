"""Application runtime state and dependency probe contracts."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from aegis.core.config import Settings
from aegis.core.jwks import JwkCache

DependencyProbe = Callable[[], Awaitable[None]]


@dataclass(slots=True)
class AppState:
    """Shared long-lived handles initialized and closed by FastAPI lifespan."""

    settings: Settings
    db_engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    redis: Redis
    jwk_cache: JwkCache
    postgres_probe: DependencyProbe
    redis_probe: DependencyProbe
