"""Database engine builders, startup privilege guards, and dependency probes."""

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


def build_async_engine(settings: Settings, *, database_url: str | None = None) -> AsyncEngine:
    """Create a configured async SQLAlchemy engine (defaults to migrator/admin URL)."""
    return create_async_engine(
        database_url or settings.database_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=True,
    )


def build_runtime_engine(settings: Settings) -> AsyncEngine:
    """Create the unprivileged aegis_app async engine used for request DML."""
    return build_async_engine(
        settings,
        database_url=settings.effective_runtime_database_url(),
    )


def build_platform_engine(settings: Settings) -> AsyncEngine:
    """Create the unprivileged aegis_platform async engine used for platform tables."""
    return build_async_engine(
        settings,
        database_url=settings.effective_platform_database_url(),
    )


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create the async session factory bound to a given database engine."""
    return async_sessionmaker(bind=engine, expire_on_commit=False)


async def assert_non_privileged_role(engine: AsyncEngine) -> None:
    """Fail startup if current DB role holds SUPERUSER or BYPASSRLS privileges."""
    async with engine.connect() as conn:
        row = (
            await conn.execute(
                text(
                    "SELECT current_user, r.rolsuper, r.rolbypassrls "
                    "FROM pg_roles r WHERE r.rolname = current_user"
                )
            )
        ).first()
    if row is None:
        raise RuntimeError("Could not resolve current PostgreSQL role privileges.")
    role_name, is_super, has_bypassrls = row
    if bool(is_super) or bool(has_bypassrls):
        raise RuntimeError(
            f"Refusing to run API with privileged DB role '{role_name}' "
            f"(rolsuper={bool(is_super)}, rolbypassrls={bool(has_bypassrls)})."
        )


async def check_postgres_ready(engine: AsyncEngine) -> None:
    """Verify PostgreSQL connectivity and confirm current_user remains unprivileged."""
    await assert_non_privileged_role(engine)


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Provide an unprivileged aegis_app AsyncSession for non-tenant utility handlers."""
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.aegis.session_factory
    async with session_factory() as session:
        yield session


async def get_platform_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Provide an unprivileged aegis_platform AsyncSession for platform metadata routes."""
    session_factory: async_sessionmaker[AsyncSession] = (
        request.app.state.aegis.platform_session_factory
    )
    async with session_factory() as session:
        yield session
