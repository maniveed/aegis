"""Tenant-scoped usage, ledger, budget, and monthly statement endpoints (/v1/usage)."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.auth import Principal, get_current_principal
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.logging import get_request_id
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import TenantContext, get_tenant_context, get_tenant_session
from aegis.cost.budgets import (
    current_billing_period,
    get_tenant_budget,
    reconcile_redis_spend,
    upsert_tenant_budget,
)
from aegis.cost.rating import rate_pending_usage_events
from aegis.cost.statements import run_monthly_close_for_tenant
from aegis.cost.tenant_usage import (
    get_closed_monthly_statement,
    get_tenant_period_usage_report,
    list_closed_monthly_statements,
)
from aegis.db.repositories import AuditLogRepository

router = APIRouter(prefix="/usage", tags=["usage"])


class FeatureUsageItem(BaseModel):
    """Per-feature resource counters inside a tenant billing period."""

    feature: str
    requests_count: int
    tokens_in: int
    tokens_out: int
    tokens_cached: int
    cpu_ms: int
    stored_bytes: int


class TenantUsageResponse(BaseModel):
    """Exact integer micro-USD usage and ledger summary for the caller's tenant."""

    period: str
    currency: str = "USD"
    unit: str = "micro_usd"
    direct_cost_micros: int
    shared_cost_micros: int
    adjustments_micros: int
    unrated_estimated_micros: int
    total_cost_micros: int
    monthly_limit_micros: int | None
    exceed_action: str | None
    degrade_model_alias: str | None
    features: list[FeatureUsageItem]


class TenantBudgetResponse(BaseModel):
    """Active tenant budget policy state with live reconciled spend."""

    period: str
    monthly_limit_micros: int
    alert_threshold_pct: int
    exceed_action: str
    degrade_model_alias: str
    current_spend_micros: int
    last_alert_period: str | None
    last_exceeded_period: str | None


class UpdateTenantBudgetRequest(BaseModel):
    """Payload updating the verified caller tenant's monthly micro-USD budget policy."""

    monthly_limit_micros: int = Field(ge=0, le=1_000_000_000_000)
    alert_threshold_pct: int = Field(default=80, ge=1, le=100)
    exceed_action: Literal["block", "degrade"] = "block"
    degrade_model_alias: Literal["fast", "balanced", "local", "mock"] = "fast"


class RateNowResponse(BaseModel):
    """Result of rating pending outbox usage_events for the caller's tenant."""

    events_rated: int
    reconciled_spend_micros: int


class MonthlyStatementResponse(BaseModel):
    """Immutable monthly statement summary and cryptographic digests."""

    id: UUID
    period: str
    status: str
    direct_cost_micros: int
    shared_cost_micros: int
    adjustments_micros: int
    total_cost_micros: int
    total_requests: int
    total_tokens: int
    statement_sha256: str
    pdf_sha256: str
    closed_at: datetime
    statement_json: dict[str, object]


@router.get("", operation_id="getTenantUsage", response_model=TenantUsageResponse)
@requires(Permission.USAGE_READ)
async def get_usage(
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
    period: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
) -> TenantUsageResponse:
    """Return exact integer micro-USD usage and cost totals for the caller's tenant."""
    report = await get_tenant_period_usage_report(session, period=period)
    return TenantUsageResponse(
        period=report.period,
        direct_cost_micros=report.direct_cost_micros,
        shared_cost_micros=report.shared_cost_micros,
        adjustments_micros=report.adjustments_micros,
        unrated_estimated_micros=report.unrated_estimated_micros,
        total_cost_micros=report.total_cost_micros,
        monthly_limit_micros=report.monthly_limit_micros,
        exceed_action=report.exceed_action,
        degrade_model_alias=report.degrade_model_alias,
        features=[
            FeatureUsageItem(
                feature=item.feature,
                requests_count=item.requests_count,
                tokens_in=item.tokens_in,
                tokens_out=item.tokens_out,
                tokens_cached=item.tokens_cached,
                cpu_ms=item.cpu_ms,
                stored_bytes=item.stored_bytes,
            )
            for item in report.features
        ],
    )


@router.get("/budget", operation_id="getTenantBudget", response_model=TenantBudgetResponse)
@requires(Permission.USAGE_READ)
async def get_budget(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
    period: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
) -> TenantBudgetResponse:
    """Return active monthly budget configuration and reconciled spend for caller tenant."""
    state: AppState = request.app.state.aegis
    resolved_period = period or current_billing_period()
    budget = await get_tenant_budget(session)
    if budget is None:
        raise AegisError(
            status_code=404,
            code=ErrorCode.NOT_FOUND,
            title="Budget not configured",
            detail="No monthly budget policy is configured for this tenant.",
        )
    spend = await reconcile_redis_spend(session, state.redis, period=resolved_period)
    return TenantBudgetResponse(
        period=resolved_period,
        monthly_limit_micros=int(budget.monthly_limit_micros),
        alert_threshold_pct=int(budget.alert_threshold_pct),
        exceed_action=budget.exceed_action,
        degrade_model_alias=budget.degrade_model_alias,
        current_spend_micros=spend,
        last_alert_period=budget.last_alert_period,
        last_exceeded_period=budget.last_exceeded_period,
    )


@router.put("/budget", operation_id="upsertTenantBudget", response_model=TenantBudgetResponse)
@requires(Permission.APIKEY_MANAGE)
async def update_budget(
    payload: UpdateTenantBudgetRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> TenantBudgetResponse:
    """Create or update the verified caller tenant's monthly integer micro-USD budget."""
    state: AppState = request.app.state.aegis
    resolved_period = current_billing_period()
    budget = await upsert_tenant_budget(
        session,
        monthly_limit_micros=payload.monthly_limit_micros,
        alert_threshold_pct=payload.alert_threshold_pct,
        exceed_action=payload.exceed_action,
        degrade_model_alias=payload.degrade_model_alias,
        updated_by_user_id=principal.user_id,
    )
    spend = await reconcile_redis_spend(session, state.redis, period=resolved_period)
    actor = (
        f"user:{principal.user_id}"
        if principal.user_id is not None
        else f"subject:{principal.subject}"
    )
    await AuditLogRepository.append_event(
        session,
        actor=actor,
        action="budget.updated",
        resource="budget:monthly",
        trace_id=get_request_id(),
        metadata={
            "monthly_limit_micros": int(budget.monthly_limit_micros),
            "exceed_action": budget.exceed_action,
            "degrade_model_alias": budget.degrade_model_alias,
        },
    )
    return TenantBudgetResponse(
        period=resolved_period,
        monthly_limit_micros=int(budget.monthly_limit_micros),
        alert_threshold_pct=int(budget.alert_threshold_pct),
        exceed_action=budget.exceed_action,
        degrade_model_alias=budget.degrade_model_alias,
        current_spend_micros=spend,
        last_alert_period=budget.last_alert_period,
        last_exceeded_period=budget.last_exceeded_period,
    )


@router.post("/rate-now", operation_id="rateTenantUsageNow", response_model=RateNowResponse)
@requires(Permission.APIKEY_MANAGE)
async def rate_now(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> RateNowResponse:
    """Synchronously rate any pending outbox usage_events for the caller's tenant."""
    state: AppState = request.app.state.aegis
    rated = await rate_pending_usage_events(session)
    reconciled = await reconcile_redis_spend(
        session,
        state.redis,
        period=current_billing_period(),
    )
    return RateNowResponse(events_rated=rated, reconciled_spend_micros=reconciled)


@router.get(
    "/statements",
    operation_id="listTenantStatements",
    response_model=list[MonthlyStatementResponse],
)
@requires(Permission.USAGE_READ)
async def list_statements(
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> list[MonthlyStatementResponse]:
    """List immutable closed monthly statements for the caller's tenant."""
    rows = await list_closed_monthly_statements(session)
    return [
        MonthlyStatementResponse(
            id=row.id,
            period=row.period,
            status=row.status,
            direct_cost_micros=int(row.direct_cost_micros),
            shared_cost_micros=int(row.shared_cost_micros),
            adjustments_micros=int(row.adjustments_micros),
            total_cost_micros=int(row.total_cost_micros),
            total_requests=int(row.total_requests),
            total_tokens=int(row.total_tokens),
            statement_sha256=row.statement_sha256,
            pdf_sha256=row.pdf_sha256,
            closed_at=row.closed_at,
            statement_json=dict(row.statement_json),
        )
        for row in rows
    ]


@router.post(
    "/statements/{period}/close",
    operation_id="closeTenantStatementPeriod",
    response_model=MonthlyStatementResponse,
)
@requires(Permission.APIKEY_MANAGE)
async def close_statement_period(
    period: str,
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> MonthlyStatementResponse:
    """Rate pending events and freeze an immutable deterministic statement for YYYY-MM."""
    if len(period) != 7 or period[4] != "-" or not period[:4].isdigit() or not period[5:].isdigit():
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Invalid period format",
            detail="Period must follow YYYY-MM formatting.",
        )
    await rate_pending_usage_events(session)
    row = await run_monthly_close_for_tenant(
        session,
        tenant_slug=tenant_context.tenant_slug,
        tenant_name=tenant_context.tenant_slug,
        period=period,
    )
    return MonthlyStatementResponse(
        id=row.id,
        period=row.period,
        status=row.status,
        direct_cost_micros=int(row.direct_cost_micros),
        shared_cost_micros=int(row.shared_cost_micros),
        adjustments_micros=int(row.adjustments_micros),
        total_cost_micros=int(row.total_cost_micros),
        total_requests=int(row.total_requests),
        total_tokens=int(row.total_tokens),
        statement_sha256=row.statement_sha256,
        pdf_sha256=row.pdf_sha256,
        closed_at=row.closed_at,
        statement_json=dict(row.statement_json),
    )


@router.get(
    "/statements/{period}",
    operation_id="getTenantStatement",
    response_model=MonthlyStatementResponse,
)
@requires(Permission.USAGE_READ)
async def get_statement(
    period: str,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> MonthlyStatementResponse:
    """Retrieve an immutable closed monthly statement by YYYY-MM period."""
    row = await get_closed_monthly_statement(session, period=period)
    if row is None:
        raise AegisError(
            status_code=404,
            code=ErrorCode.NOT_FOUND,
            title="Statement not found",
            detail=f"No closed statement exists for period {period}.",
        )
    return MonthlyStatementResponse(
        id=row.id,
        period=row.period,
        status=row.status,
        direct_cost_micros=int(row.direct_cost_micros),
        shared_cost_micros=int(row.shared_cost_micros),
        adjustments_micros=int(row.adjustments_micros),
        total_cost_micros=int(row.total_cost_micros),
        total_requests=int(row.total_requests),
        total_tokens=int(row.total_tokens),
        statement_sha256=row.statement_sha256,
        pdf_sha256=row.pdf_sha256,
        closed_at=row.closed_at,
        statement_json=dict(row.statement_json),
    )


@router.get(
    "/statements/{period}/pdf",
    operation_id="downloadTenantStatementPdf",
)
@requires(Permission.USAGE_READ)
async def download_statement_pdf(
    period: str,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> Response:
    """Download deterministic PDF bytes for a closed monthly statement."""
    row = await get_closed_monthly_statement(session, period=period)
    if row is None:
        raise AegisError(
            status_code=404,
            code=ErrorCode.NOT_FOUND,
            title="Statement not found",
            detail=f"No closed statement exists for period {period}.",
        )
    return Response(
        content=row.pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="aegis-statement-{period}.pdf"',
            "X-Statement-SHA256": row.statement_sha256,
            "X-PDF-SHA256": row.pdf_sha256,
        },
    )
