"""Transaction-scoped TenantContext and RLS session binding helpers."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegis.core.auth import Principal, get_current_principal
from aegis.core.logging import reset_log_tenant_id, set_log_tenant_id
from aegis.db.rls import TENANT_SETTING_KEY

_tenant_id_ctx: ContextVar[UUID | None] = ContextVar("aegis_tenant_id", default=None)
_principal_ctx: ContextVar[Principal | None] = ContextVar("aegis_principal", default=None)


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Verified tenant boundary bound exclusively from authenticated Principal."""

    tenant_id: UUID
    tenant_slug: str
    principal: Principal


@dataclass(frozen=True, slots=True)
class TenantScopeTokens:
    """ContextVar reset tokens paired with an active tenant execution scope."""

    tenant_token: Token[UUID | None]
    principal_token: Token[Principal | None]
    log_tenant_token: Token[str | None]


def bind_tenant_context(
    tenant_id: UUID,
    *,
    principal: Principal | None = None,
) -> TenantScopeTokens:
    """Bind verified tenant identity into ContextVars for downstream repositories."""
    return TenantScopeTokens(
        tenant_token=_tenant_id_ctx.set(tenant_id),
        principal_token=_principal_ctx.set(principal),
        log_tenant_token=set_log_tenant_id(str(tenant_id)),
    )


def reset_tenant_context(tokens: TenantScopeTokens) -> None:
    """Restore previous ContextVar state when leaving a tenant execution scope."""
    _tenant_id_ctx.reset(tokens.tenant_token)
    _principal_ctx.reset(tokens.principal_token)
    reset_log_tenant_id(tokens.log_tenant_token)


def get_optional_tenant_id() -> UUID | None:
    """Return active tenant_id UUID if bound in current context, else None."""
    return _tenant_id_ctx.get()


def require_tenant_id() -> UUID:
    """Return active tenant_id from ContextVar or fail closed if unbound."""
    tenant_id = _tenant_id_ctx.get()
    if tenant_id is None:
        raise RuntimeError("TenantContext is not bound in the active execution scope.")
    return tenant_id


def get_optional_principal() -> Principal | None:
    """Return the active Principal from ContextVar if executing inside a request scope."""
    return _principal_ctx.get()


async def bind_tenant_session(session: AsyncSession, tenant_id: UUID) -> None:
    """Set transaction-local app.tenant_id for PostgreSQL FORCE RLS enforcement."""
    await session.execute(
        text(f"SELECT set_config('{TENANT_SETTING_KEY}', :tid, true)"),
        {"tid": str(tenant_id)},
    )


@asynccontextmanager
async def tenant_session_scope(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    tenant_id: UUID,
    principal: Principal | None = None,
) -> AsyncIterator[AsyncSession]:
    """Open a single transaction bound to tenant_id for CLI, platform actions, and Prover."""
    tokens = bind_tenant_context(tenant_id, principal=principal)
    try:
        async with session_factory() as session, session.begin():
            await bind_tenant_session(session, tenant_id)
            yield session
    finally:
        reset_tenant_context(tokens)


def get_tenant_context(
    principal: Annotated[Principal, Depends(get_current_principal)],
) -> TenantContext:
    """Derive TenantContext strictly from the verified authentication Principal."""
    return TenantContext(
        tenant_id=principal.tenant_id,
        tenant_slug=principal.tenant_slug,
        principal=principal,
    )


async def get_tenant_session(
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
) -> AsyncIterator[AsyncSession]:
    """Provide an aegis_app transaction scoped by RLS and TenantContext for one request."""
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.aegis.session_factory
    async with tenant_session_scope(
        session_factory,
        tenant_id=principal.tenant_id,
        principal=principal,
    ) as session:
        yield session
