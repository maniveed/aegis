"""Tenant audit log inspection, chain verification, and platform Merkle anchor routes."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.audit.chain import verify_tenant_chain_in_session
from aegis.audit.merkle import verify_anchor_snapshot
from aegis.audit.service import anchor_audit_merkle_platform, verify_audit_platform
from aegis.core.idempotency import (
    compute_request_hash,
    extract_idempotency_key,
    lookup_platform_idempotency,
    store_platform_idempotency,
)
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import TenantContext, get_tenant_context, get_tenant_session
from aegis.db.engine import get_platform_session
from aegis.db.models import AuditLog, AuditMerkleAnchor
from aegis.db.repositories import AuditLogRepository

router = APIRouter(tags=["audit"])


class AuditLogEntryResponse(BaseModel):
    """Single immutable tamper-chained audit log record for caller's tenant."""

    id: UUID
    seq: int
    actor: str
    action: str
    resource: str
    trace_id: str | None
    payload_hash: str
    prev_hash: str
    hash: str
    ts: datetime


class TenantAuditVerifyResponse(BaseModel):
    """Tenant audit hash-chain & latest anchor inclusion proof verification response."""

    tenant_id: UUID
    valid: bool
    checked_count: int
    head_seq: int
    head_hash: str
    first_broken_seq: int | None = None
    first_broken_id: UUID | None = None
    reason: str | None = None
    anchor_mismatches: list[str]


class PlatformAnchorResponse(BaseModel):
    """Summary of one anchored cross-tenant Merkle root record in WORM storage."""

    id: UUID
    merkle_root: str
    leaf_count: int
    worm_uri: str
    worm_version_id: str | None
    retention_until: datetime
    anchored_at: datetime


class PlatformVerifyResponse(BaseModel):
    """Platform-wide cryptographic audit verification report across all tenants."""

    valid: bool
    tenants_checked: int
    broken_tenants: list[dict[str, object]]
    anchor_mismatches: list[str]
    checked_anchor_id: UUID | None = None
    checked_merkle_root: str | None = None


@router.get(
    "/audit",
    operation_id="listAuditEvents",
    response_model=list[AuditLogEntryResponse],
)
@requires(Permission.AUDIT_READ)
async def list_audit_events(
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
    action: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AuditLogEntryResponse]:
    """List append-only audit chain entries scoped strictly to caller TenantContext."""
    rows = await AuditLogRepository.list_events(
        session,
        action=action,
        limit=limit,
        offset=offset,
    )
    return [
        AuditLogEntryResponse(
            id=row.id,
            seq=int(row.seq),
            actor=row.actor,
            action=row.action,
            resource=row.resource,
            trace_id=row.trace_id,
            payload_hash=row.payload_hash,
            prev_hash=row.prev_hash,
            hash=row.hash,
            ts=row.ts,
        )
        for row in rows
    ]


@router.post(
    "/audit/verify",
    operation_id="verifyTenantAuditChain",
    response_model=TenantAuditVerifyResponse,
)
@requires(Permission.AUDIT_READ)
async def verify_tenant_audit(
    request: Request,
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> TenantAuditVerifyResponse:
    """Recompute and verify caller tenant's entire SHA-256 audit hash chain + anchor."""
    state: AppState = request.app.state.aegis
    res = await verify_tenant_chain_in_session(session)

    anchor_mismatches: list[str] = []
    async with state.platform_session_factory() as p_session:
        latest_anchor = (
            (
                await p_session.execute(
                    select(AuditMerkleAnchor)
                    .order_by(AuditMerkleAnchor.anchored_at.desc(), AuditMerkleAnchor.id.desc())
                    .limit(1)
                )
            )
            .scalars()
            .first()
        )
    if latest_anchor is not None:
        tid_str = str(tenant_context.tenant_id)
        heads_map = dict(latest_anchor.heads_json)
        entry = heads_map.get(tid_str)
        if isinstance(entry, dict):
            seq_val = entry.get("seq")
            hist_lookup: dict[tuple[str, int], str] = {}
            if isinstance(seq_val, int) and seq_val > 0:
                hist_hash = (
                    await session.execute(
                        select(AuditLog.hash).where(AuditLog.seq == seq_val).limit(1)
                    )
                ).scalar_one_or_none()
                if hist_hash is not None:
                    hist_lookup[(tid_str, seq_val)] = str(hist_hash)
            anchor_mismatches = verify_anchor_snapshot(
                expected_root=latest_anchor.merkle_root,
                anchored_heads={tid_str: entry},
                historical_hash_lookup=hist_lookup,
                latest_seq_lookup={tid_str: res.head_seq},
            )

    overall_valid = res.valid and not anchor_mismatches
    if not overall_valid:
        state.metrics.record_audit_verify_failure()

    return TenantAuditVerifyResponse(
        tenant_id=res.tenant_id,
        valid=overall_valid,
        checked_count=res.checked_count,
        head_seq=res.head_seq,
        head_hash=res.head_hash,
        first_broken_seq=res.first_broken_seq,
        first_broken_id=res.first_broken_id,
        reason=res.reason,
        anchor_mismatches=anchor_mismatches,
    )


@router.get(
    "/platform/audit/anchors",
    operation_id="listPlatformAuditAnchors",
    response_model=list[PlatformAnchorResponse],
)
@requires(Permission.TENANT_PROVISION)
async def list_platform_anchors(
    session: Annotated[AsyncSession, Depends(get_platform_session)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> list[PlatformAnchorResponse]:
    """List anchored cross-tenant Merkle roots stored in WORM storage (platform_admin only)."""
    rows = list(
        (
            await session.execute(
                select(AuditMerkleAnchor)
                .order_by(AuditMerkleAnchor.anchored_at.desc(), AuditMerkleAnchor.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return [
        PlatformAnchorResponse(
            id=row.id,
            merkle_root=row.merkle_root,
            leaf_count=int(row.leaf_count),
            worm_uri=row.worm_uri,
            worm_version_id=row.worm_version_id,
            retention_until=row.retention_until,
            anchored_at=row.anchored_at,
        )
        for row in rows
    ]


@router.post(
    "/platform/audit/anchor",
    operation_id="createPlatformAuditAnchor",
    response_model=PlatformAnchorResponse,
)
@requires(Permission.TENANT_PROVISION)
async def create_platform_anchor(request: Request) -> PlatformAnchorResponse | JSONResponse:
    """Compute a cross-tenant Merkle root right now and persist it to WORM storage."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash({"action": "anchor"})
    if idem_key is not None:
        cached = await lookup_platform_idempotency(
            state.redis,
            scope_id="platform",
            endpoint="POST:/v1/platform/audit/anchor",
            idempotency_key=idem_key,
            request_hash=req_hash,
            metrics=state.metrics,
        )
        if cached is not None:
            return JSONResponse(
                status_code=cached[0],
                content=cached[1],
                headers={"X-Idempotency-Replayed": "true"},
            )
    res = await anchor_audit_merkle_platform(
        settings=state.settings,
        app_sessions=state.session_factory,
        platform_sessions=state.platform_session_factory,
        worm_store=state.worm_store,
        metrics=state.metrics,
    )
    resp = PlatformAnchorResponse(
        id=res.anchor_id,
        merkle_root=res.merkle_root,
        leaf_count=res.leaf_count,
        worm_uri=res.worm_receipt.uri,
        worm_version_id=res.worm_receipt.version_id,
        retention_until=res.worm_receipt.retention_until,
        anchored_at=res.anchored_at,
    )
    if idem_key is not None:
        await store_platform_idempotency(
            state.redis,
            scope_id="platform",
            endpoint="POST:/v1/platform/audit/anchor",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_body=resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return resp


@router.post(
    "/platform/audit/verify",
    operation_id="verifyPlatformAuditChains",
    response_model=PlatformVerifyResponse,
)
@requires(Permission.TENANT_PROVISION)
async def verify_platform_audit(request: Request) -> PlatformVerifyResponse:
    """Verify every tenant hash chain and latest WORM Merkle anchor across the gateway."""
    state: AppState = request.app.state.aegis
    report = await verify_audit_platform(
        app_sessions=state.session_factory,
        platform_sessions=state.platform_session_factory,
        check_anchors=True,
        worm_store=state.worm_store,
        metrics=state.metrics,
    )
    broken = [
        {
            "tenant_id": str(r.tenant_id),
            "first_broken_seq": r.first_broken_seq,
            "first_broken_id": str(r.first_broken_id) if r.first_broken_id else None,
            "reason": r.reason,
        }
        for r in report.tenant_results
        if not r.valid
    ]
    return PlatformVerifyResponse(
        valid=report.valid,
        tenants_checked=len(report.tenant_results),
        broken_tenants=broken,
        anchor_mismatches=list(report.anchor_mismatches),
        checked_anchor_id=report.checked_anchor_id,
        checked_merkle_root=report.checked_merkle_root,
    )
