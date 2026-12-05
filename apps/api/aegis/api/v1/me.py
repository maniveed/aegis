"""Caller identity inspection endpoint (/v1/me)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from aegis.core.auth import Principal, get_current_principal
from aegis.core.rbac import Role, authenticated_route

router = APIRouter(tags=["identity"])


class MeResponse(BaseModel):
    """Caller identity, verified tenant boundary, role, and effective permissions."""

    user_id: UUID | None
    subject: str
    tenant_id: UUID
    tenant_slug: str
    role: Role
    auth_method: str
    permissions: list[str]
    scopes: list[str] | None = None


@router.get("/me", operation_id="getMe", response_model=MeResponse)
@authenticated_route
async def get_me(
    principal: Annotated[Principal, Depends(get_current_principal)],
) -> MeResponse:
    """Return verified caller identity and permissions derived strictly from token/key."""
    return MeResponse(
        user_id=principal.user_id,
        subject=principal.subject,
        tenant_id=principal.tenant_id,
        tenant_slug=principal.tenant_slug,
        role=principal.role,
        auth_method=principal.auth_method,
        permissions=sorted(perm.value for perm in principal.effective_permissions),
        scopes=sorted(principal.scopes) if principal.scopes is not None else None,
    )
