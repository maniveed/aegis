"""Tenant-scoped Idempotency-Key replay cache preventing duplicate mutations & billing."""

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from fastapi import Request
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.errors import AegisError, ErrorCode
from aegis.core.metrics import MetricsRegistry
from aegis.core.tenancy import require_tenant_id
from aegis.db.models import IdempotencyRecord

_KEY_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def extract_idempotency_key(request: Request) -> str | None:
    """Validate optional Idempotency-Key request header without trusting arbitrary bytes."""
    raw = request.headers.get("idempotency-key")
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if not _KEY_PATTERN.fullmatch(cleaned):
        raise AegisError(
            status_code=400,
            code=ErrorCode.BAD_REQUEST,
            title="Invalid Idempotency-Key header",
            detail="Idempotency-Key must match ^[A-Za-z0-9._:-]{1,128}$.",
        )
    return cleaned


def compute_request_hash(payload: Any) -> str:
    """Compute canonical SHA-256 hex digest over normalized JSON/primitive request content."""
    if isinstance(payload, bytes):
        return hashlib.sha256(payload).hexdigest()
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


async def lookup_idempotent_response(
    session: AsyncSession,
    *,
    endpoint: str,
    idempotency_key: str,
    request_hash: str,
    metrics: MetricsRegistry | None = None,
) -> tuple[int, dict[str, object]] | None:
    """Return cached (status_code, response_json) or raise 409 on payload mismatch."""
    tenant_id = require_tenant_id()
    now = datetime.now(UTC)
    stmt = (
        select(IdempotencyRecord)
        .where(
            IdempotencyRecord.tenant_id == tenant_id,
            IdempotencyRecord.endpoint == endpoint[:128],
            IdempotencyRecord.idempotency_key == idempotency_key[:128],
            IdempotencyRecord.expires_at > now,
        )
        .limit(1)
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()
    if existing is None:
        return None
    if not hmac.compare_digest(existing.request_hash, request_hash):
        raise AegisError(
            status_code=409,
            code=ErrorCode.CONFLICT,
            title="Idempotency-Key conflict",
            detail="Idempotency-Key was already used with a different request payload.",
        )
    if metrics is not None:
        metrics.idempotency_replays_total.labels(endpoint=endpoint[:64]).inc()
    return int(existing.status_code), dict(existing.response_json)


async def store_idempotent_response(
    session: AsyncSession,
    *,
    endpoint: str,
    idempotency_key: str,
    request_hash: str,
    status_code: int,
    response_json: dict[str, object],
    ttl_seconds: int = 86400,
) -> None:
    """Persist idempotent replay record atomically within the active tenant transaction."""
    tenant_id = require_tenant_id()
    expires_at = datetime.now(UTC) + timedelta(seconds=max(60, ttl_seconds))
    stmt = (
        pg_insert(IdempotencyRecord)
        .values(
            id=uuid4(),
            tenant_id=tenant_id,
            endpoint=endpoint[:128],
            idempotency_key=idempotency_key[:128],
            request_hash=request_hash,
            status_code=status_code,
            response_json=response_json,
            expires_at=expires_at,
        )
        .on_conflict_do_nothing(
            index_elements=["tenant_id", "endpoint", "idempotency_key"],
        )
    )
    await session.execute(stmt)


async def lookup_platform_idempotency(
    redis: Redis,
    *,
    scope_id: str,
    endpoint: str,
    idempotency_key: str,
    request_hash: str,
    metrics: MetricsRegistry | None = None,
) -> tuple[int, object] | None:
    """Lookup cached response in Redis for platform endpoints lacking TenantContext."""
    redis_key = f"aegis:idem:platform:{scope_id}:{endpoint}:{idempotency_key}"
    try:
        raw = await redis.get(redis_key)
    except RedisError:
        return None
    if not isinstance(raw, str):
        return None
    doc = json.loads(raw)
    if not hmac.compare_digest(str(doc.get("request_hash", "")), request_hash):
        raise AegisError(
            status_code=409,
            code=ErrorCode.CONFLICT,
            title="Idempotency-Key conflict",
            detail="Idempotency-Key was already used with a different request payload.",
        )
    if metrics is not None:
        metrics.idempotency_replays_total.labels(endpoint=endpoint[:64]).inc()
    return int(doc["status_code"]), doc["response"]


async def store_platform_idempotency(
    redis: Redis,
    *,
    scope_id: str,
    endpoint: str,
    idempotency_key: str,
    request_hash: str,
    status_code: int,
    response_body: object,
    ttl_seconds: int = 86400,
) -> None:
    """Persist platform-scoped idempotency record in Redis best-effort cleanly."""
    redis_key = f"aegis:idem:platform:{scope_id}:{endpoint}:{idempotency_key}"
    payload = json.dumps(
        {
            "request_hash": request_hash,
            "status_code": status_code,
            "response": response_body,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    try:
        await redis.set(redis_key, payload, ex=max(60, ttl_seconds), nx=True)
    except RedisError:
        return
