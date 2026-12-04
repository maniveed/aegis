"""Database engine and connectivity probe helpers."""

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from aegis.core.config import Settings


def build_async_engine(settings: Settings) -> AsyncEngine:
    """Create the shared SQLAlchemy async engine configured for pool health."""
    return create_async_engine(
        settings.database_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=True,
    )


async def check_postgres_ready(engine: AsyncEngine) -> None:
    """Verify PostgreSQL connectivity by executing a lightweight SELECT 1 probe."""
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))
