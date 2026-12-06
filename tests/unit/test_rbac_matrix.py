"""Generated permission-matrix tests (7 roles x 13 permissions) and route coverage lint."""

import httpx
import pytest
from fastapi import APIRouter
from fastapi.routing import APIRoute

from aegis.core.config import Settings
from aegis.core.errors import ErrorCode
from aegis.core.rbac import (
    PERMISSION_MATRIX,
    Permission,
    Role,
    get_auth_policy,
    has_permission,
)
from aegis.main import create_app

EXPECTED_GRANTS: dict[Role, set[Permission]] = {
    Role.MEMBER: {
        Permission.CHAT_USE,
        Permission.DOC_READ,
    },
    Role.ANALYST: {
        Permission.CHAT_USE,
        Permission.DOC_READ,
        Permission.DOC_WRITE,
        Permission.DOC_DELETE,
        Permission.USAGE_READ,
    },
    Role.TENANT_ADMIN: {
        Permission.CHAT_USE,
        Permission.DOC_READ,
        Permission.DOC_WRITE,
        Permission.DOC_DELETE,
        Permission.PII_REVEAL,
        Permission.GUARDRAIL_EDIT,
        Permission.USER_MANAGE,
        Permission.APIKEY_MANAGE,
        Permission.AUDIT_READ,
        Permission.USAGE_READ,
    },
    Role.SECURITY_AUDITOR: {
        Permission.AUDIT_READ,
    },
    Role.FINANCE_VIEWER: {
        Permission.COST_READ,
    },
    Role.PLATFORM_ADMIN: {
        Permission.USER_MANAGE,
        Permission.APIKEY_MANAGE,
        Permission.AUDIT_READ,
        Permission.USAGE_READ,
        Permission.COST_READ,
        Permission.TENANT_PROVISION,
        Permission.KEY_ROTATE,
    },
    Role.SERVICE: {
        Permission.CHAT_USE,
        Permission.DOC_READ,
    },
}


def _all_matrix_cells() -> list[tuple[Role, Permission, bool]]:
    cells: list[tuple[Role, Permission, bool]] = []
    for role in Role:
        granted = EXPECTED_GRANTS[role]
        for permission in Permission:
            cells.append((role, permission, permission in granted))
    return cells


@pytest.mark.parametrize(("role", "permission", "expected"), _all_matrix_cells())
def test_permission_matrix_cell(
    role: Role,
    permission: Permission,
    expected: bool,
) -> None:
    """Assert every single (role, permission) cell, including every denial."""
    assert role in PERMISSION_MATRIX
    assert has_permission(role, permission) is expected


def test_api_key_scope_intersection_never_escalates() -> None:
    """API key scopes narrow role permissions and never grant unheld permissions."""
    narrowed = frozenset({Permission.CHAT_USE.value})
    assert has_permission(Role.SERVICE, Permission.CHAT_USE, scopes=narrowed) is True
    assert has_permission(Role.SERVICE, Permission.DOC_READ, scopes=narrowed) is False

    escalated = frozenset({Permission.TENANT_PROVISION.value, Permission.PII_REVEAL.value})
    assert has_permission(Role.SERVICE, Permission.TENANT_PROVISION, scopes=escalated) is False
    assert has_permission(Role.MEMBER, Permission.PII_REVEAL, scopes=escalated) is False


def _iter_v1_endpoints(app: object) -> list[tuple[set[str] | None, str, object]]:
    from fastapi import FastAPI

    assert isinstance(app, FastAPI)
    found: list[tuple[set[str] | None, str, object]] = []
    for route in app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/v1"):
            found.append((route.methods, route.path, route.endpoint))
        elif hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                if isinstance(ctx.path, str) and ctx.path.startswith("/v1"):
                    found.append((ctx.methods, ctx.path, ctx.endpoint))
    return found


def test_every_v1_route_declares_explicit_auth_policy() -> None:
    """Fail CI if any /v1 route omits @requires, @authenticated_route, or @public_route."""
    app = create_app(Settings(env="ci"))
    v1_routes = _iter_v1_endpoints(app)
    assert len(v1_routes) >= 14, f"Expected registered /v1 routes, found: {v1_routes}"

    missing = [
        f"{sorted(methods or ())} {path}"
        for methods, path, endpoint in v1_routes
        if get_auth_policy(endpoint) is None
    ]
    assert missing == [], f"Routes missing explicit auth policy decorator: {missing}"


async def test_undecorated_route_fails_closed_at_runtime() -> None:
    """Even if a route slips past lint, enforce_route_policy denies access with 403."""
    from aegis.api.v1.router import v1_router

    app = create_app(Settings(env="ci"))
    rogue_router = APIRouter()

    @rogue_router.get("/rogue-untagged")
    async def rogue_endpoint() -> dict[str, str]:
        return {"leak": "should_never_run"}

    # Mount under /v1 with the same router dependencies as v1_router.
    app.include_router(
        rogue_router,
        prefix="/v1",
        dependencies=v1_router.dependencies,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        resp = await client.get("/v1/rogue-untagged")

    assert resp.status_code == 403
    assert resp.json()["code"] == ErrorCode.FORBIDDEN


def test_no_openapi_schema_accepts_tenant_id_input() -> None:
    """Enforce Rule Zero: no endpoint query, header, or body schema accepts tenant_id."""
    app = create_app(Settings(env="ci"))
    spec = app.openapi()
    offenders: list[str] = []

    for path, methods in spec.get("paths", {}).items():
        for method, operation in methods.items():
            for param in operation.get("parameters", []):
                if param.get("name") == "tenant_id":
                    offenders.append(f"{method.upper()} {path} param=tenant_id")

    for schema_name, schema_def in spec.get("components", {}).get("schemas", {}).items():
        if schema_name.endswith("Request") and "tenant_id" in schema_def.get("properties", {}):
            offenders.append(f"schema {schema_name}.tenant_id")

    assert offenders == [], f"Rule Zero violation in OpenAPI spec: {offenders}"
