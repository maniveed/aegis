"""Platform-only tenant provisioning endpoints (/v1/platform/tenants)."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.errors import AegisError, ErrorCode
from aegis.core.rbac import Permission, requires
from aegis.db.engine import get_db_session
from aegis.db.models import Tenant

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


@router.post(
    "",
    operation_id="provisionTenant",
    response_model=TenantResponse,
    status_code=status.HTTP_201_CREATED,
)
@requires(Permission.TENANT_PROVISION)
async def provision_tenant(
    payload: ProvisionTenantRequest,
    session: Annotated[AsyncSession, Depends(get_db_session)],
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
    session: Annotated[AsyncSession, Depends(get_db_session)],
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
