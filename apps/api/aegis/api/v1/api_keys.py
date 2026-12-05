"""Tenant-scoped API key lifecycle endpoints (/v1/api-keys)."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.api_keys import generate_api_key
from aegis.core.auth import Principal, get_current_principal
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.rbac import Permission, Role, permissions_for_role, requires
from aegis.core.state import AppState
from aegis.db.engine import get_db_session
from aegis.db.models import ApiKey

router = APIRouter(prefix="/api-keys", tags=["api-keys"])


class CreateApiKeyRequest(BaseModel):
    """Payload to mint a scoped, expiring API key within the caller's tenant."""

    name: str = Field(min_length=1, max_length=128)
    role: Literal["service", "member", "analyst", "platform_admin"] = "service"
    scopes: list[Permission] = Field(default_factory=lambda: [Permission.CHAT_USE])
    expires_in_days: int | None = Field(default=90, ge=1, le=365)


class ApiKeySummary(BaseModel):
    """Non-secret API key metadata returned by listing endpoints."""

    id: UUID
    name: str
    prefix: str
    role: str
    scopes: list[str]
    expires_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class CreateApiKeyResponse(ApiKeySummary):
    """Creation response containing plaintext_key returned exactly once."""

    plaintext_key: str


@router.post(
    "",
    operation_id="createApiKey",
    response_model=CreateApiKeyResponse,
    status_code=status.HTTP_201_CREATED,
)
@requires(Permission.APIKEY_MANAGE)
async def create_api_key(
    payload: CreateApiKeyRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> CreateApiKeyResponse:
    """Create a new scoped API key inside the caller's verified tenant."""
    state: AppState = request.app.state.aegis
    target_role = Role(payload.role)
    if target_role == Role.PLATFORM_ADMIN and principal.role != Role.PLATFORM_ADMIN:
        raise AegisError(
            status_code=403,
            code=ErrorCode.FORBIDDEN,
            title="Forbidden",
            detail="Only platform_admin may issue platform_admin API keys.",
        )

    allowed_for_role = permissions_for_role(target_role)
    if any(scope not in allowed_for_role for scope in payload.scopes):
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Invalid API key scopes",
            detail="One or more requested scopes exceed the target API key role.",
        )
    if principal.role != Role.PLATFORM_ADMIN and any(
        scope not in principal.effective_permissions for scope in payload.scopes
    ):
        raise AegisError(
            status_code=403,
            code=ErrorCode.FORBIDDEN,
            title="Forbidden",
            detail="Cannot grant scopes the caller does not hold.",
        )

    pepper = state.settings.api_key_pepper.get_secret_value()
    plaintext, prefix, secret_hash = generate_api_key(pepper)
    expires_at = (
        datetime.now(UTC) + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days is not None
        else None
    )

    record = ApiKey(
        tenant_id=principal.tenant_id,
        created_by_user_id=principal.user_id,
        name=payload.name.strip(),
        prefix=prefix,
        secret_hash=secret_hash,
        role=target_role.value,
        scopes=sorted({scope.value for scope in payload.scopes}),
        expires_at=expires_at,
    )
    session.add(record)
    await session.commit()
    await session.refresh(record)

    return CreateApiKeyResponse(
        id=record.id,
        name=record.name,
        prefix=record.prefix,
        role=record.role,
        scopes=list(record.scopes),
        expires_at=record.expires_at,
        revoked_at=record.revoked_at,
        created_at=record.created_at,
        plaintext_key=plaintext,
    )


@router.get("", operation_id="listApiKeys", response_model=list[ApiKeySummary])
@requires(Permission.APIKEY_MANAGE)
async def list_api_keys(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> list[ApiKeySummary]:
    """List non-secret API key metadata belonging strictly to the caller's tenant."""
    stmt = (
        select(ApiKey)
        .where(ApiKey.tenant_id == principal.tenant_id)
        .order_by(ApiKey.created_at.desc())
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [
        ApiKeySummary(
            id=row.id,
            name=row.name,
            prefix=row.prefix,
            role=row.role,
            scopes=list(row.scopes),
            expires_at=row.expires_at,
            revoked_at=row.revoked_at,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.delete(
    "/{key_id}",
    operation_id="revokeApiKey",
    status_code=status.HTTP_204_NO_CONTENT,
)
@requires(Permission.APIKEY_MANAGE)
async def revoke_api_key(
    key_id: UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> Response:
    """Revoke an API key inside the caller's tenant; foreign/missing IDs return 404."""
    stmt = select(ApiKey).where(
        ApiKey.id == key_id,
        ApiKey.tenant_id == principal.tenant_id,
    )
    record = (await session.execute(stmt)).scalar_one_or_none()
    if record is None:
        raise AegisError(
            status_code=404,
            code=ErrorCode.NOT_FOUND,
            title="Resource not found",
            detail="API key not found.",
        )

    if record.revoked_at is None:
        record.revoked_at = datetime.now(UTC)
        await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
