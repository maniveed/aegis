"""Platform finance cost views and pool/reconciliation actions (/v1/platform/costs)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.idempotency import (
    compute_request_hash,
    extract_idempotency_key,
    lookup_platform_idempotency,
    store_platform_idempotency,
)
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import tenant_session_scope
from aegis.cost.allocator import (
    PoolWeights,
    allocate_shared_pool_platform,
    post_shared_allocations_to_ledgers,
)
from aegis.cost.anomaly import list_platform_cost_alerts
from aegis.cost.platform_store import (
    list_infra_cost_pools,
    list_price_book,
    query_platform_monthly_costs,
)
from aegis.cost.rating import rate_pending_usage_events
from aegis.cost.reconcile import (
    ProviderExportRow,
    generate_synthetic_mock_export,
    reconcile_provider_export,
)
from aegis.cost.statements import run_monthly_close_for_tenant
from aegis.db.engine import get_platform_session
from aegis.db.models import Tenant

router = APIRouter(prefix="/platform/costs", tags=["platform-costs"])


class PlatformTenantCostSummary(BaseModel):
    """Content-free per-tenant monthly cost aggregate read via aegis_platform."""

    tenant_id: UUID
    tenant_slug: str
    tenant_name: str
    period: str
    requests_count: int
    tokens_in: int
    tokens_out: int
    tokens_cached: int
    cpu_ms: int
    stored_bytes: int
    direct_cost_micros: int
    adjustment_micros: int
    shared_cost_micros: int
    total_cost_micros: int


class InfraPoolSummary(BaseModel):
    """Shared infrastructure pool definition and allocation status."""

    id: UUID
    period: str
    pool_name: str
    pool_micros: int
    allocated_at: datetime | None


class PlatformCostsResponse(BaseModel):
    """Cross-tenant finance summary isolated strictly to platform.* aggregates."""

    currency: str = "USD"
    unit: str = "micro_usd"
    total_direct_micros: int
    total_shared_micros: int
    total_adjustment_micros: int
    total_cost_micros: int
    tenants: list[PlatformTenantCostSummary]
    pools: list[InfraPoolSummary]


class CostAlertResponse(BaseModel):
    """Non-PII budget threshold, anomaly (z > 3), or reconciliation (>1%) alert."""

    id: UUID
    tenant_id: UUID | None
    alert_kind: str
    period: str
    severity: str
    metric_value: int
    threshold_value: int
    details_json: dict[str, object]
    created_at: datetime


class PriceBookEntryResponse(BaseModel):
    """Effective-dated integer micro-USD price book entry."""

    id: UUID
    provider: str
    model: str
    feature: str
    in_micros_per_1m: int
    out_micros_per_1m: int
    cached_micros_per_1m: int
    effective_from: datetime
    effective_to: datetime | None


class AllocatePoolRequest(BaseModel):
    """Create and allocate a shared monthly infrastructure pool using largest-remainder."""

    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    pool_name: str = Field(min_length=1, max_length=64, default="shared-infra")
    pool_micros: int = Field(ge=0, le=1_000_000_000_000)
    weight_requests: int = Field(default=1, ge=0, le=10_000)
    weight_cpu_ms: int = Field(default=1, ge=0, le=10_000)
    weight_stored_mib: int = Field(default=1, ge=0, le=10_000)
    weight_tokens: int = Field(default=1, ge=0, le=10_000)


class TenantAllocationShare(BaseModel):
    """Allocated share row for one tenant inside a shared infra pool."""

    tenant_id: UUID
    allocated_micros: int


class AllocatePoolResponse(BaseModel):
    """Largest-remainder allocation result verifying sum(shares) == pool_micros."""

    pool_id: UUID
    period: str
    pool_name: str
    pool_micros: int
    allocated_sum_micros: int
    ledger_rows_written: int
    shares: list[TenantAllocationShare]


class ReconcileProviderItem(BaseModel):
    """Optional external provider line item for manual reconciliation comparison."""

    provider: str
    model: str = "*"
    feature: str = "chat"
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    reported_micros: int = Field(ge=0)


class ReconcileRequest(BaseModel):
    """Trigger reconciliation against synthetic mock export or explicit provider export rows."""

    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    inject_variance_bps: int = Field(default=0, ge=-10_000, le=50_000)
    export_rows: list[ReconcileProviderItem] | None = None


class ReconciliationSummaryResponse(BaseModel):
    """Per-provider integer micro-USD variance comparison against exported totals."""

    provider: str
    period: str
    ledger_micros: int
    provider_micros: int
    variance_micros: int
    variance_bps: int
    alert_triggered: bool


class ClosePeriodRequest(BaseModel):
    """Execute deterministic monthly close across all active tenants for YYYY-MM."""

    period: str = Field(pattern=r"^\d{4}-\d{2}$")


class ClosedTenantChecksum(BaseModel):
    """Closed monthly statement checksum metadata for a single tenant."""

    tenant_id: UUID
    tenant_slug: str
    period: str
    total_cost_micros: int
    statement_sha256: str
    pdf_sha256: str


@router.get("", operation_id="getPlatformCosts", response_model=PlatformCostsResponse)
@requires(Permission.COST_READ)
async def get_platform_costs(
    platform_session: Annotated[AsyncSession, Depends(get_platform_session)],
    period: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
) -> PlatformCostsResponse:
    """Return content-free monthly tenant cost aggregates (readable by finance_viewer)."""
    rows = await query_platform_monthly_costs(platform_session, period=period)
    pools = await list_infra_cost_pools(platform_session, period=period)
    total_direct = sum(r.direct_cost_micros for r in rows)
    total_shared = sum(r.shared_cost_micros for r in rows)
    total_adj = sum(r.adjustment_micros for r in rows)
    total_all = sum(r.total_cost_micros for r in rows)

    return PlatformCostsResponse(
        total_direct_micros=total_direct,
        total_shared_micros=total_shared,
        total_adjustment_micros=total_adj,
        total_cost_micros=total_all,
        tenants=[
            PlatformTenantCostSummary(
                tenant_id=r.tenant_id,
                tenant_slug=r.tenant_slug,
                tenant_name=r.tenant_name,
                period=r.period,
                requests_count=r.requests_count,
                tokens_in=r.tokens_in,
                tokens_out=r.tokens_out,
                tokens_cached=r.tokens_cached,
                cpu_ms=r.cpu_ms,
                stored_bytes=r.stored_bytes,
                direct_cost_micros=r.direct_cost_micros,
                adjustment_micros=r.adjustment_micros,
                shared_cost_micros=r.shared_cost_micros,
                total_cost_micros=r.total_cost_micros,
            )
            for r in rows
        ],
        pools=[
            InfraPoolSummary(
                id=p.id,
                period=p.period,
                pool_name=p.pool_name,
                pool_micros=int(p.pool_micros),
                allocated_at=p.allocated_at,
            )
            for p in pools
        ],
    )


@router.get(
    "/alerts",
    operation_id="listPlatformCostAlerts",
    response_model=list[CostAlertResponse],
)
@requires(Permission.COST_READ)
async def get_cost_alerts(
    platform_session: Annotated[AsyncSession, Depends(get_platform_session)],
    period: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
) -> list[CostAlertResponse]:
    """List non-PII budget threshold, anomaly z-score, and reconciliation variance alerts."""
    rows = await list_platform_cost_alerts(platform_session, period=period)
    return [
        CostAlertResponse(
            id=row.id,
            tenant_id=row.tenant_id,
            alert_kind=row.alert_kind,
            period=row.period,
            severity=row.severity,
            metric_value=int(row.metric_value),
            threshold_value=int(row.threshold_value),
            details_json=dict(row.details_json),
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.get(
    "/price-book",
    operation_id="listPlatformPriceBook",
    response_model=list[PriceBookEntryResponse],
)
@requires(Permission.COST_READ)
async def get_price_book(
    platform_session: Annotated[AsyncSession, Depends(get_platform_session)],
) -> list[PriceBookEntryResponse]:
    """List effective-dated integer micro-USD price book entries."""
    rows = await list_price_book(platform_session)
    return [
        PriceBookEntryResponse(
            id=row.id,
            provider=row.provider,
            model=row.model,
            feature=row.feature,
            in_micros_per_1m=int(row.in_micros_per_1m),
            out_micros_per_1m=int(row.out_micros_per_1m),
            cached_micros_per_1m=int(row.cached_micros_per_1m),
            effective_from=row.effective_from,
            effective_to=row.effective_to,
        )
        for row in rows
    ]


@router.post("/pools", operation_id="allocatePlatformCostPool", response_model=AllocatePoolResponse)
@requires(Permission.TENANT_PROVISION)
async def allocate_pool(
    payload: AllocatePoolRequest,
    request: Request,
    platform_session: Annotated[AsyncSession, Depends(get_platform_session)],
) -> AllocatePoolResponse | JSONResponse:
    """Allocate a shared infra cost pool via largest-remainder and write tenant ledger entries."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_platform_idempotency(
            state.redis,
            scope_id="platform",
            endpoint="POST:/v1/platform/costs/pools",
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
    pool, shares = await allocate_shared_pool_platform(
        platform_session,
        period=payload.period,
        pool_name=payload.pool_name,
        pool_micros=payload.pool_micros,
        weights=PoolWeights(
            requests=payload.weight_requests,
            cpu_ms=payload.weight_cpu_ms,
            stored_mib=payload.weight_stored_mib,
            tokens=payload.weight_tokens,
        ),
    )
    await platform_session.commit()
    written = 0
    if shares:
        written = await post_shared_allocations_to_ledgers(
            state.session_factory,
            pool_id=pool.id,
            pool_name=pool.pool_name,
            period=pool.period,
            shares=shares,
        )
    resp = AllocatePoolResponse(
        pool_id=pool.id,
        period=pool.period,
        pool_name=pool.pool_name,
        pool_micros=int(pool.pool_micros),
        allocated_sum_micros=sum(shares.values()),
        ledger_rows_written=written,
        shares=[
            TenantAllocationShare(tenant_id=tid, allocated_micros=amt)
            for tid, amt in sorted(shares.items(), key=lambda kv: str(kv[0]))
        ],
    )
    if idem_key is not None:
        await store_platform_idempotency(
            state.redis,
            scope_id="platform",
            endpoint="POST:/v1/platform/costs/pools",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_body=resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return resp


@router.post(
    "/reconcile",
    operation_id="reconcilePlatformProviderExport",
    response_model=list[ReconciliationSummaryResponse],
)
@requires(Permission.TENANT_PROVISION)
async def reconcile_costs(
    payload: ReconcileRequest,
    request: Request,
    platform_session: Annotated[AsyncSession, Depends(get_platform_session)],
) -> list[ReconciliationSummaryResponse] | JSONResponse:
    """Reconcile direct ledger totals against provider export rows (>1% alerts)."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_platform_idempotency(
            state.redis,
            scope_id="platform",
            endpoint="POST:/v1/platform/costs/reconcile",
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
    if payload.export_rows is not None:
        exports = [
            ProviderExportRow(
                provider=item.provider,
                model=item.model,
                feature=item.feature,
                period=item.period,
                reported_micros=item.reported_micros,
            )
            for item in payload.export_rows
        ]
    else:
        exports = await generate_synthetic_mock_export(
            platform_session,
            period=payload.period,
            inject_variance_bps=payload.inject_variance_bps,
        )
    results = await reconcile_provider_export(
        platform_session,
        period=payload.period,
        export_rows=exports,
    )
    await platform_session.commit()
    resp_list = [
        ReconciliationSummaryResponse(
            provider=res.provider,
            period=res.period,
            ledger_micros=res.ledger_micros,
            provider_micros=res.provider_micros,
            variance_micros=res.variance_micros,
            variance_bps=res.variance_bps,
            alert_triggered=res.alert_triggered,
        )
        for res in results
    ]
    if idem_key is not None:
        await store_platform_idempotency(
            state.redis,
            scope_id="platform",
            endpoint="POST:/v1/platform/costs/reconcile",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_body=[item.model_dump(mode="json") for item in resp_list],
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return resp_list


@router.post(
    "/close",
    operation_id="runPlatformMonthlyClose",
    response_model=list[ClosedTenantChecksum],
)
@requires(Permission.TENANT_PROVISION)
async def run_platform_close(
    payload: ClosePeriodRequest,
    request: Request,
    platform_session: Annotated[AsyncSession, Depends(get_platform_session)],
) -> list[ClosedTenantChecksum] | JSONResponse:
    """Rate pending events and freeze monthly statements deterministically for all tenants."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_platform_idempotency(
            state.redis,
            scope_id="platform",
            endpoint="POST:/v1/platform/costs/close",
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
    tenants = list(
        (
            await platform_session.execute(
                select(Tenant).where(Tenant.status != "shredded").order_by(Tenant.slug.asc())
            )
        )
        .scalars()
        .all()
    )
    checksums: list[ClosedTenantChecksum] = []
    for tenant in tenants:
        async with tenant_session_scope(state.session_factory, tenant_id=tenant.id) as t_session:
            await rate_pending_usage_events(t_session)
            stmt = await run_monthly_close_for_tenant(
                t_session,
                tenant_slug=tenant.slug,
                tenant_name=tenant.name,
                period=payload.period,
            )
            checksums.append(
                ClosedTenantChecksum(
                    tenant_id=tenant.id,
                    tenant_slug=tenant.slug,
                    period=stmt.period,
                    total_cost_micros=int(stmt.total_cost_micros),
                    statement_sha256=stmt.statement_sha256,
                    pdf_sha256=stmt.pdf_sha256,
                )
            )
    if idem_key is not None:
        await store_platform_idempotency(
            state.redis,
            scope_id="platform",
            endpoint="POST:/v1/platform/costs/close",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_body=[item.model_dump(mode="json") for item in checksums],
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return checksums
