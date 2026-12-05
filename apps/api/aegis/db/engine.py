"""Database engine, session factory, and connectivity probe helpers."""

from collections.abc import AsyncIterator

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from aegis.core.config import Settings


def build_async_engine(settings: Settings) -> AsyncEngine:
    """Create the shared SQLAlchemy async engine configured for pool health."""
    return create_async_engine(
        settings.database_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=True,
    )


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create the async session factory bound to the shared database engine."""
    return async_sessionmaker(bind=engine, expire_on_commit=False)


async def check_postgres_ready(engine: AsyncEngine) -> None:
    """Verify PostgreSQL connectivity by executing a lightweight SELECT 1 probe."""
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Provide an AsyncSession for the duration of a single HTTP request."""
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.aegis.session_factory
    async with session_factory() as session:
        yield session
