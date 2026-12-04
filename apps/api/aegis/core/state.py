"""Application runtime state and dependency probe contracts."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine

from aegis.core.config import Settings

DependencyProbe = Callable[[], Awaitable[None]]


@dataclass(slots=True)
class AppState:
    """Shared long-lived handles initialized and closed by FastAPI lifespan."""

    settings: Settings
    db_engine: AsyncEngine
    redis: Redis
    postgres_probe: DependencyProbe
    redis_probe: DependencyProbe
