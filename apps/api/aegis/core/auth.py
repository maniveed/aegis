"""OIDC JWT and HMAC API-key authentication, JIT provisioning, and RBAC enforcement."""

import asyncio
import hmac
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.api_keys import extract_api_key_prefix, verify_api_key_digest
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.rbac import (
    Permission,
    Role,
    get_auth_policy,
    permissions_for_role,
)
from aegis.core.state import AppState
from aegis.db.models import ApiKey, User
from aegis.db.rls import TENANT_SETTING_KEY

_BEARER_SCHEME = HTTPBearer(auto_error=False)
_VALID_ROLES: frozenset[str] = frozenset(role.value for role in Role)
_DUMMY_DIGEST = "0" * 64


@dataclass(frozen=True, slots=True)
class Principal:
    """Verified caller identity, tenant boundary, role, and effective permissions."""

    subject: str
    user_id: UUID | None
    tenant_id: UUID
    tenant_slug: str
    role: Role
    auth_method: Literal["oidc", "api_key"]
    scopes: frozenset[str] | None
    effective_permissions: frozenset[Permission]
    api_key_id: UUID | None = None


def _unauthorized() -> AegisError:
    return AegisError(
        status_code=401,
        code=ErrorCode.UNAUTHORIZED,
        title="Authentication failed",
        detail="Authentication credentials could not be verified.",
    )


def _forbidden(detail: str = "Access denied.") -> AegisError:
    return AegisError(
        status_code=403,
        code=ErrorCode.FORBIDDEN,
        title="Forbidden",
        detail=detail,
    )


def _extract_role_from_claims(claims: dict[str, Any]) -> Role:
    raw_roles = claims.get("roles")
    if isinstance(raw_roles, str):
        candidates = [raw_roles]
    elif isinstance(raw_roles, list):
        candidates = [item for item in raw_roles if isinstance(item, str)]
    else:
        candidates = []

    matched = [Role(item) for item in candidates if item in _VALID_ROLES]
    unique_roles = set(matched)
    if len(unique_roles) != 1:
        raise _forbidden()
    return next(iter(unique_roles))


async def _bind_session_tenant(session: AsyncSession, tenant_id: UUID) -> None:
    await session.execute(
        text(f"SELECT set_config('{TENANT_SETTING_KEY}', :tid, true)"),
        {"tid": str(tenant_id)},
    )


async def _find_active_tenant_row(session: AsyncSession, tid: str) -> tuple[UUID, str]:
    row = (
        await session.execute(
            text("SELECT tenant_id, slug, status FROM platform.fn_lookup_tenant(:tid)"),
            {"tid": tid},
        )
    ).first()
    if row is None:
        raise _unauthorized()
    tenant_id = row.tenant_id if isinstance(row.tenant_id, UUID) else UUID(str(row.tenant_id))
    tenant_slug = str(row.slug)
    tenant_status = str(row.status)
    if tenant_status != "active":
        raise _forbidden()
    return tenant_id, tenant_slug


async def _jit_provision_or_load_user(
    *,
    session: AsyncSession,
    tenant_id: UUID,
    subject: str,
    email: str | None,
    display_name: str | None,
    claim_role: Role,
) -> User:
    stmt = select(User).where(User.tenant_id == tenant_id, User.idp_subject == subject)
    existing = (await session.execute(stmt)).scalar_one_or_none()
    if existing is None:
        insert_stmt = (
            pg_insert(User)
            .values(
                tenant_id=tenant_id,
                idp_subject=subject,
                email=email,
                display_name=display_name,
                role=claim_role.value,
                status="active",
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "idp_subject"])
        )
        await session.execute(insert_stmt)
        await session.flush()
        existing = (await session.execute(stmt)).scalar_one_or_none()
        if existing is None:
            raise _unauthorized()

    if existing.status != "active":
        raise _forbidden()
    return existing


async def _authenticate_jwt(
    *,
    token: str,
    state: AppState,
) -> Principal:
    settings = state.settings
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise _unauthorized() from exc

    alg = header.get("alg")
    kid = header.get("kid")
    if (
        not isinstance(alg, str)
        or alg not in settings.oidc_allowed_algorithms
        or not isinstance(kid, str)
        or not kid.strip()
    ):
        raise _unauthorized()

    signing_key = await state.jwk_cache.get_signing_key(kid)
    try:
        claims = jwt.decode(
            token,
            key=signing_key.key,
            algorithms=list(settings.oidc_allowed_algorithms),
            issuer=settings.oidc_issuer,
            audience=settings.oidc_audience,
            leeway=settings.jwt_clock_skew_seconds,
            options={
                "require": ["exp", "iss", "aud", "sub"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except jwt.PyJWTError as exc:
        raise _unauthorized() from exc

    subject = claims.get("sub")
    tid = claims.get("tid")
    if not isinstance(subject, str) or not subject.strip():
        raise _unauthorized()
    if not isinstance(tid, str) or not tid.strip():
        raise _unauthorized()

    claim_role = _extract_role_from_claims(claims)
    raw_email = claims.get("email")
    email = raw_email if isinstance(raw_email, str) else None
    raw_name = claims.get("name") or claims.get("preferred_username")
    display_name = raw_name if isinstance(raw_name, str) else None

    async with state.session_factory() as session, session.begin():
        tenant_id, tenant_slug = await _find_active_tenant_row(session, tid.strip())
        await _bind_session_tenant(session, tenant_id)
        user = await _jit_provision_or_load_user(
            session=session,
            tenant_id=tenant_id,
            subject=subject,
            email=email,
            display_name=display_name,
            claim_role=claim_role,
        )

    if user.role not in _VALID_ROLES:
        raise _forbidden()
    db_role = Role(user.role)
    return Principal(
        subject=subject,
        user_id=user.id,
        tenant_id=tenant_id,
        tenant_slug=tenant_slug,
        role=db_role,
        auth_method="oidc",
        scopes=None,
        effective_permissions=permissions_for_role(db_role),
    )


@dataclass(frozen=True, slots=True)
class _CachedApiKey:
    secret_hash: str
    expires_at: datetime | None
    principal: Principal


class ApiKeyAuthCache:
    """Short-TTL HMAC-verified API-key lookup cache with singleflight DB coalescing."""

    def __init__(self, *, ttl_seconds: float = 2.0) -> None:
        """Initialize per-app API key auth cache with bounded TTL and invalidation hooks."""
        self._ttl = max(0.1, ttl_seconds)
        self._entries: dict[str, tuple[float, _CachedApiKey]] = {}
        self._inflight: dict[str, asyncio.Future[_CachedApiKey]] = {}

    def get(self, prefix: str) -> _CachedApiKey | None:
        """Return active cached key metadata if within TTL and not expired."""
        cached = self._entries.get(prefix)
        if cached is None:
            return None
        mono_exp, item = cached
        if time.monotonic() > mono_exp:
            self._entries.pop(prefix, None)
            return None
        if item.expires_at is not None and item.expires_at <= datetime.now(UTC):
            self._entries.pop(prefix, None)
            return None
        return item

    def set(self, prefix: str, item: _CachedApiKey) -> None:
        """Store verified active API key digest and Principal for short TTL."""
        self._entries[prefix] = (time.monotonic() + self._ttl, item)

    def invalidate_key(self, api_key_id: UUID) -> None:
        """Evict any cached API key matching api_key_id immediately upon revocation."""
        stale = [
            k for k, (_, item) in self._entries.items() if item.principal.api_key_id == api_key_id
        ]
        for k in stale:
            self._entries.pop(k, None)

    def invalidate_tenant(self, tenant_id: UUID) -> None:
        """Evict all cached API keys belonging to tenant_id upon suspension/offboarding."""
        stale = [
            k for k, (_, item) in self._entries.items() if item.principal.tenant_id == tenant_id
        ]
        for k in stale:
            self._entries.pop(k, None)

    def get_inflight(self, prefix: str) -> asyncio.Future[_CachedApiKey] | None:
        """Return active singleflight lookup future for prefix if present."""
        return self._inflight.get(prefix)

    def set_inflight(self, prefix: str, future: asyncio.Future[_CachedApiKey]) -> None:
        """Register an in-flight DB verification future for prefix."""
        self._inflight[prefix] = future

    def clear_inflight(self, prefix: str) -> None:
        """Remove finished singleflight future for prefix."""
        self._inflight.pop(prefix, None)


async def _load_verified_api_key_entry(
    *,
    prefix: str,
    state: AppState,
) -> _CachedApiKey:
    """Resolve and validate API key record and tenant/user status from Postgres once."""
    async with state.session_factory() as session, session.begin():
        dir_row = (
            await session.execute(
                text(
                    "SELECT tenant_id, slug, status FROM platform.fn_lookup_api_key_tenant(:prefix)"
                ),
                {"prefix": prefix},
            )
        ).first()
        if dir_row is None:
            raise _unauthorized()

        tenant_id = (
            dir_row.tenant_id
            if isinstance(dir_row.tenant_id, UUID)
            else UUID(str(dir_row.tenant_id))
        )
        tenant_slug = str(dir_row.slug)
        tenant_status = str(dir_row.status)

        await _bind_session_tenant(session, tenant_id)
        api_key = (
            await session.execute(select(ApiKey).where(ApiKey.prefix == prefix))
        ).scalar_one_or_none()
        if api_key is None:
            raise _unauthorized()

        now = datetime.now(UTC)
        if api_key.revoked_at is not None:
            raise _unauthorized()
        if api_key.expires_at is not None and api_key.expires_at <= now:
            raise _unauthorized()
        if tenant_status != "active":
            raise _forbidden()

        if api_key.created_by_user_id is not None:
            creator = (
                await session.execute(select(User).where(User.id == api_key.created_by_user_id))
            ).scalar_one_or_none()
            if creator is not None and creator.status != "active":
                raise _forbidden()

    if api_key.role not in _VALID_ROLES:
        raise _forbidden()
    key_role = Role(api_key.role)
    allowed_scopes = frozenset(api_key.scopes)
    effective = frozenset(
        perm for perm in permissions_for_role(key_role) if perm.value in allowed_scopes
    )
    principal = Principal(
        subject=f"api_key:{api_key.prefix}",
        user_id=api_key.created_by_user_id,
        tenant_id=tenant_id,
        tenant_slug=tenant_slug,
        role=key_role,
        auth_method="api_key",
        scopes=allowed_scopes,
        effective_permissions=effective,
        api_key_id=api_key.id,
    )
    return _CachedApiKey(
        secret_hash=api_key.secret_hash,
        expires_at=api_key.expires_at,
        principal=principal,
    )


async def _authenticate_api_key(
    *,
    raw_key: str,
    state: AppState,
) -> Principal:
    pepper = state.settings.api_key_pepper.get_secret_value()
    prefix = extract_api_key_prefix(raw_key)
    if prefix is None:
        # Run a dummy constant-time comparison to avoid prefix-shape timing differences.
        hmac.compare_digest(_DUMMY_DIGEST, _DUMMY_DIGEST)
        raise _unauthorized()

    cache = getattr(state, "api_key_cache", None)
    entry = cache.get(prefix) if isinstance(cache, ApiKeyAuthCache) else None
    if entry is None:
        if isinstance(cache, ApiKeyAuthCache):
            inflight = cache.get_inflight(prefix)
            if inflight is not None:
                try:
                    entry = await asyncio.shield(inflight)
                except AegisError:
                    verify_api_key_digest(raw_key, _DUMMY_DIGEST, pepper)
                    raise
            else:
                loop = asyncio.get_running_loop()
                fut: asyncio.Future[_CachedApiKey] = loop.create_future()
                cache.set_inflight(prefix, fut)
                try:
                    entry = await _load_verified_api_key_entry(prefix=prefix, state=state)
                    cache.set(prefix, entry)
                    if not fut.done():
                        fut.set_result(entry)
                except BaseException as exc:
                    if not fut.done():
                        fut.set_exception(exc)
                    raise
                finally:
                    cache.clear_inflight(prefix)
        else:
            entry = await _load_verified_api_key_entry(prefix=prefix, state=state)

    if not verify_api_key_digest(raw_key, entry.secret_hash, pepper):
        raise _unauthorized()
    return entry.principal


async def authenticate_request(
    *,
    request: Request,
    bearer: HTTPAuthorizationCredentials | None,
) -> Principal:
    """Authenticate caller from Bearer OIDC JWT or API key, resolving verified Principal."""
    state: AppState = request.app.state.aegis
    if bearer is not None and bearer.credentials.strip():
        token = bearer.credentials.strip()
        if extract_api_key_prefix(token) is not None or token.startswith("ae_live_"):
            return await _authenticate_api_key(raw_key=token, state=state)
        return await _authenticate_jwt(token=token, state=state)

    api_key_header = request.headers.get("x-api-key")
    if api_key_header and api_key_header.strip():
        return await _authenticate_api_key(raw_key=api_key_header.strip(), state=state)

    raise _unauthorized()


async def enforce_route_policy(
    request: Request,
    bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(_BEARER_SCHEME)],
) -> None:
    """Enforce route-level RBAC policy declared on every /v1 endpoint, failing closed."""
    route = request.scope.get("route")
    endpoint = getattr(route, "endpoint", None)
    policy = get_auth_policy(endpoint)
    if policy is None:
        raise _forbidden("Endpoint lacks an explicit authorization declaration.")

    if policy.mode == "public":
        return

    principal = await authenticate_request(request=request, bearer=bearer)
    request.state.principal = principal

    if policy.mode == "permission" and (
        policy.permission is None or policy.permission not in principal.effective_permissions
    ):
        raise _forbidden("Insufficient permissions.")


def get_current_principal(request: Request) -> Principal:
    """Return the authenticated Principal verified by enforce_route_policy."""
    principal = getattr(request.state, "principal", None)
    if not isinstance(principal, Principal):
        raise _unauthorized()
    return principal
