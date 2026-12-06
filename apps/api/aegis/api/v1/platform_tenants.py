"""Platform-only tenant provisioning, key rotation, and crypto-shred offboarding."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.crypto import DecryptionError
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import tenant_session_scope
from aegis.db.engine import get_platform_session
from aegis.db.models import Tenant
from aegis.db.repositories import TenantKeyRepository

router = APIRouter(prefix="/platform/tenants", tags=["platform"])


class ProvisionTenantRequest(BaseModel):
    """Payload to onboard a new isolated tenant."""

    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
    name: str = Field(min_length=2, max_length=255)
    plan: Literal["starter", "standard", "enterprise"] = "standard"
    region: str = Field(default="ap-south-1", min_length=2, max_length=64)


class TenantResponse(BaseModel):
    """Tenant metadata returned by platform provisioning routes."""

    id: UUID
    slug: str
    name: str
    status: str
    plan: str
    region: str
    created_at: datetime


class KeyRotationResponse(BaseModel):
    """Metadata of newly minted active DEK version for a tenant."""

    key_version: int
    status: str
    kms_key_ref: str
    created_at: datetime


class OffboardTenantResponse(BaseModel):
    """Confirmation of tenant offboarding and cryptographic DEK destruction."""

    id: UUID
    slug: str
    status: str
    shredded_keys: int


def _tenant_not_found() -> AegisError:
    return AegisError(
        status_code=404,
        code=ErrorCode.NOT_FOUND,
        title="Resource not found",
        detail="Tenant not found.",
    )


@router.post(
    "",
    operation_id="provisionTenant",
    response_model=TenantResponse,
    status_code=status.HTTP_201_CREATED,
)
@requires(Permission.TENANT_PROVISION)
async def provision_tenant(
    payload: ProvisionTenantRequest,
    session: Annotated[AsyncSession, Depends(get_platform_session)],
) -> TenantResponse:
    """Provision a new active tenant record (platform_admin only)."""
    tenant = Tenant(
        slug=payload.slug,
        name=payload.name.strip(),
        status="active",
        plan=payload.plan,
        region=payload.region.strip(),
    )
    session.add(tenant)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise AegisError(
            status_code=409,
            code=ErrorCode.CONFLICT,
            title="Tenant already exists",
            detail="A tenant with that slug already exists.",
        ) from exc

    await session.refresh(tenant)
    return TenantResponse(
        id=tenant.id,
        slug=tenant.slug,
        name=tenant.name,
        status=tenant.status,
        plan=tenant.plan,
        region=tenant.region,
        created_at=tenant.created_at,
    )


@router.get(
    "",
    operation_id="listPlatformTenants",
    response_model=list[TenantResponse],
)
@requires(Permission.TENANT_PROVISION)
async def list_platform_tenants(
    session: Annotated[AsyncSession, Depends(get_platform_session)],
) -> list[TenantResponse]:
    """List provisioned tenants across the platform (platform_admin only)."""
    rows = (await session.execute(select(Tenant).order_by(Tenant.created_at.asc()))).scalars().all()
    return [
        TenantResponse(
            id=row.id,
            slug=row.slug,
            name=row.name,
            status=row.status,
            plan=row.plan,
            region=row.region,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.post(
    "/{id}/keys/rotate",
    operation_id="rotateTenantKey",
    response_model=KeyRotationResponse,
)
@requires(Permission.KEY_ROTATE)
async def rotate_tenant_key(
    id: UUID,
    request: Request,
    platform_session: Annotated[AsyncSession, Depends(get_platform_session)],
) -> KeyRotationResponse:
    """Mint a new active DEK version for an active tenant (platform_admin only)."""
    tenant = (
        await platform_session.execute(select(Tenant).where(Tenant.id == id))
    ).scalar_one_or_none()
    if tenant is None:
        raise _tenant_not_found()
    if tenant.status != "active":
        raise AegisError(
            status_code=409,
            code=ErrorCode.CONFLICT,
            title="Tenant not active",
            detail="Cannot rotate keys for an inactive or offboarded tenant.",
        )

    state: AppState = request.app.state.aegis
    async with tenant_session_scope(state.session_factory, tenant_id=tenant.id) as tenant_session:
        try:
            rotated = await TenantKeyRepository.rotate_dek(tenant_session, state.key_provider)
        except DecryptionError as exc:
            raise AegisError(
                status_code=409,
                code=ErrorCode.CONFLICT,
                title="Key rotation rejected",
                detail="Tenant keys cannot be rotated in current state.",
            ) from exc

        return KeyRotationResponse(
            key_version=rotated.key_version,
            status=rotated.status,
            kms_key_ref=rotated.kms_key_ref,
            created_at=rotated.created_at,
        )


@router.delete(
    "/{id}",
    operation_id="offboardTenant",
    response_model=OffboardTenantResponse,
)
@requires(Permission.TENANT_PROVISION)
async def offboard_tenant(
    id: UUID,
    request: Request,
    platform_session: Annotated[AsyncSession, Depends(get_platform_session)],
) -> OffboardTenantResponse:
    """Offboard a tenant and crypto-shred all wrapped DEKs in app.tenant_keys."""
    tenant = (
        await platform_session.execute(select(Tenant).where(Tenant.id == id))
    ).scalar_one_or_none()
    if tenant is None:
        raise _tenant_not_found()

    tenant.status = "offboarded"
    await platform_session.commit()

    state: AppState = request.app.state.aegis
    async with tenant_session_scope(state.session_factory, tenant_id=tenant.id) as tenant_session:
        shredded = await TenantKeyRepository.crypto_shred(tenant_session)

    return OffboardTenantResponse(
        id=tenant.id,
        slug=tenant.slug,
        status=tenant.status,
        shredded_keys=shredded,
    )
