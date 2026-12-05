"""Declarative 7-role RBAC permission matrix and route protection decorators."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

_AUTH_POLICY_ATTR = "_aegis_auth_policy"


class Role(StrEnum):
    """Canonical AEGIS RBAC roles (Section 3.2 + ADR-0002 service role)."""

    MEMBER = "member"
    ANALYST = "analyst"
    TENANT_ADMIN = "tenant_admin"
    SECURITY_AUDITOR = "security_auditor"
    FINANCE_VIEWER = "finance_viewer"
    PLATFORM_ADMIN = "platform_admin"
    SERVICE = "service"


class Permission(StrEnum):
    """Granular permissions declared on API routes."""

    CHAT_USE = "chat:use"
    DOC_READ = "doc:read"
    DOC_WRITE = "doc:write"
    DOC_DELETE = "doc:delete"
    PII_REVEAL = "pii:reveal"
    GUARDRAIL_EDIT = "guardrail:edit"
    USER_MANAGE = "user:manage"
    APIKEY_MANAGE = "apikey:manage"
    AUDIT_READ = "audit:read"
    USAGE_READ = "usage:read"
    COST_READ = "cost:read"
    TENANT_PROVISION = "tenant:provision"
    KEY_ROTATE = "key:rotate"


PERMISSION_MATRIX: dict[Role, frozenset[Permission]] = {
    Role.MEMBER: frozenset(
        {
            Permission.CHAT_USE,
            Permission.DOC_READ,
        }
    ),
    Role.ANALYST: frozenset(
        {
            Permission.CHAT_USE,
            Permission.DOC_READ,
            Permission.DOC_WRITE,
            Permission.DOC_DELETE,
            Permission.USAGE_READ,
        }
    ),
    Role.TENANT_ADMIN: frozenset(
        {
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
        }
    ),
    Role.SECURITY_AUDITOR: frozenset(
        {
            Permission.AUDIT_READ,
        }
    ),
    Role.FINANCE_VIEWER: frozenset(
        {
            Permission.COST_READ,
        }
    ),
    Role.PLATFORM_ADMIN: frozenset(
        {
            Permission.USER_MANAGE,
            Permission.APIKEY_MANAGE,
            Permission.AUDIT_READ,
            Permission.USAGE_READ,
            Permission.COST_READ,
            Permission.TENANT_PROVISION,
            Permission.KEY_ROTATE,
        }
    ),
    Role.SERVICE: frozenset(
        {
            Permission.CHAT_USE,
            Permission.DOC_READ,
        }
    ),
}

PLATFORM_SCOPED_ROLES: frozenset[Role] = frozenset({Role.FINANCE_VIEWER, Role.PLATFORM_ADMIN})


@dataclass(frozen=True, slots=True)
class AuthPolicy:
    """Route-level authorization metadata inspected at runtime and by CI tests."""

    mode: Literal["public", "authenticated", "permission"]
    permission: Permission | None = None


def requires(
    permission: Permission | str,
) -> Callable[[Callable[..., object]], Callable[..., object]]:
    """Attach a mandatory RBAC permission requirement to a FastAPI route handler."""
    resolved = Permission(permission)

    def decorator[F: Callable[..., object]](func: F) -> F:
        setattr(
            func,
            _AUTH_POLICY_ATTR,
            AuthPolicy(mode="permission", permission=resolved),
        )
        return func

    return decorator


def authenticated_route[F: Callable[..., object]](func: F) -> F:
    """Mark a route as requiring valid authentication without a narrower permission."""
    setattr(func, _AUTH_POLICY_ATTR, AuthPolicy(mode="authenticated"))
    return func


def public_route[F: Callable[..., object]](func: F) -> F:
    """Explicitly mark a route as unauthenticated (checked by route-coverage tests)."""
    setattr(func, _AUTH_POLICY_ATTR, AuthPolicy(mode="public"))
    return func


def get_auth_policy(endpoint: object) -> AuthPolicy | None:
    """Retrieve the declared AuthPolicy on a route handler, or None if undeclared."""
    policy = getattr(endpoint, _AUTH_POLICY_ATTR, None)
    return policy if isinstance(policy, AuthPolicy) else None


def permissions_for_role(role: Role) -> frozenset[Permission]:
    """Return the exact immutable permission set held by a role."""
    return PERMISSION_MATRIX[role]


def has_permission(
    role: Role,
    permission: Permission,
    *,
    scopes: frozenset[str] | None = None,
) -> bool:
    """Evaluate role permission, optionally intersected with API-key scopes."""
    if permission not in PERMISSION_MATRIX[role]:
        return False
    return scopes is None or permission.value in scopes
