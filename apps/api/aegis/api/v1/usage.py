"""Tenant-scoped usage, ledger, budget, and monthly statement endpoints (/v1/usage)."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.auth import Principal, get_current_principal
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.idempotency import (
    compute_request_hash,
    extract_idempotency_key,
    lookup_idempotent_response,
    store_idempotent_response,
)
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
from aegis.db.repositories import AuditLogRepository, TenantRateLimitRepository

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


class TenantRateLimitResponse(BaseModel):
    """Per-tenant RPM, TPM, burst, WFQ weight, and LLM concurrency configuration."""

    rpm_limit: int
    tpm_limit: int
    burst_pct: int
    wfq_weight: int
    concurrent_llm_limit: int


class UpdateTenantRateLimitRequest(BaseModel):
    """Payload updating caller tenant RPM/TPM/WFQ rate limits."""

    rpm_limit: int = Field(ge=1, le=100_000)
    tpm_limit: int = Field(ge=100, le=100_000_000)
    burst_pct: int = Field(default=150, ge=100, le=1000)
    wfq_weight: int = Field(default=100, ge=1, le=1000)
    concurrent_llm_limit: int = Field(default=8, ge=1, le=256)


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
) -> TenantBudgetResponse | JSONResponse:
    """Create or update the verified caller tenant's monthly integer micro-USD budget."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="PUT:/v1/usage/budget",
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
    budget_resp = TenantBudgetResponse(
        period=resolved_period,
        monthly_limit_micros=int(budget.monthly_limit_micros),
        alert_threshold_pct=int(budget.alert_threshold_pct),
        exceed_action=budget.exceed_action,
        degrade_model_alias=budget.degrade_model_alias,
        current_spend_micros=spend,
        last_alert_period=budget.last_alert_period,
        last_exceeded_period=budget.last_exceeded_period,
    )
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="PUT:/v1/usage/budget",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_json=budget_resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return budget_resp


@router.get(
    "/rate-limits", operation_id="getTenantRateLimits", response_model=TenantRateLimitResponse
)
@requires(Permission.USAGE_READ)
async def get_rate_limits(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> TenantRateLimitResponse:
    """Return active RPM, TPM, burst, WFQ weight, and concurrency limits for caller tenant."""
    state: AppState = request.app.state.aegis
    row = await TenantRateLimitRepository.get_limits(session)
    if row is None:
        return TenantRateLimitResponse(
            rpm_limit=state.settings.rate_limit_tenant_rpm,
            tpm_limit=state.settings.rate_limit_tenant_tpm,
            burst_pct=int(state.settings.rate_limit_burst_multiplier * 100),
            wfq_weight=100,
            concurrent_llm_limit=state.settings.llm_bulkhead_max_concurrency,
        )
    return TenantRateLimitResponse(
        rpm_limit=int(row.rpm_limit),
        tpm_limit=int(row.tpm_limit),
        burst_pct=int(row.burst_pct),
        wfq_weight=int(row.wfq_weight),
        concurrent_llm_limit=int(row.concurrent_llm_limit),
    )


@router.put(
    "/rate-limits", operation_id="upsertTenantRateLimits", response_model=TenantRateLimitResponse
)
@requires(Permission.APIKEY_MANAGE)
async def upsert_rate_limits(
    payload: UpdateTenantRateLimitRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> TenantRateLimitResponse | JSONResponse:
    """Create or update verified tenant RPM, TPM, burst, and WFQ concurrency limits."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="PUT:/v1/usage/rate-limits",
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

    row = await TenantRateLimitRepository.upsert_limits(
        session,
        rpm_limit=payload.rpm_limit,
        tpm_limit=payload.tpm_limit,
        burst_pct=payload.burst_pct,
        wfq_weight=payload.wfq_weight,
        concurrent_llm_limit=payload.concurrent_llm_limit,
    )
    state.rate_limiter.invalidate_tenant(principal.tenant_id)
    actor = (
        f"user:{principal.user_id}"
        if principal.user_id is not None
        else f"subject:{principal.subject}"
    )
    await AuditLogRepository.append_event(
        session,
        actor=actor,
        action="rate_limits.updated",
        resource="rate_limits:tenant",
        trace_id=get_request_id(),
        metadata={
            "rpm_limit": int(row.rpm_limit),
            "tpm_limit": int(row.tpm_limit),
            "wfq_weight": int(row.wfq_weight),
        },
    )
    resp = TenantRateLimitResponse(
        rpm_limit=int(row.rpm_limit),
        tpm_limit=int(row.tpm_limit),
        burst_pct=int(row.burst_pct),
        wfq_weight=int(row.wfq_weight),
        concurrent_llm_limit=int(row.concurrent_llm_limit),
    )
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="PUT:/v1/usage/rate-limits",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_json=resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return resp


@router.post("/rate-now", operation_id="rateTenantUsageNow", response_model=RateNowResponse)
@requires(Permission.APIKEY_MANAGE)
async def rate_now(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> RateNowResponse | JSONResponse:
    """Synchronously rate any pending outbox usage_events for the caller's tenant."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash({"action": "rate_now"})
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="POST:/v1/usage/rate-now",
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
    rated = await rate_pending_usage_events(session)
    reconciled = await reconcile_redis_spend(
        session,
        state.redis,
        period=current_billing_period(),
    )
    resp = RateNowResponse(events_rated=rated, reconciled_spend_micros=reconciled)
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="POST:/v1/usage/rate-now",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_json=resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return resp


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
    request: Request,
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> MonthlyStatementResponse | JSONResponse:
    """Rate pending events and freeze an immutable deterministic statement for YYYY-MM."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    endpoint = f"POST:/v1/usage/statements/{period}/close"
    req_hash = compute_request_hash({"period": period})
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint=endpoint,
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
    stmt_resp = MonthlyStatementResponse(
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
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint=endpoint,
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_json=stmt_resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return stmt_resp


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
