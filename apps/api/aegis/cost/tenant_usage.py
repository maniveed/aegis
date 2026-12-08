"""Tenant-scoped usage and ledger summary queries under verified FORCE RLS."""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.tenancy import require_tenant_id
from aegis.cost.budgets import compute_authoritative_period_spend, current_billing_period
from aegis.db.models import CostLedger, MonthlyStatement, TenantBudget, UsageEvent


@dataclass(frozen=True, slots=True)
class FeatureUsageSummary:
    """Per-feature token, resource, and ledger micro-USD breakdown for a tenant."""

    feature: str
    requests_count: int
    tokens_in: int
    tokens_out: int
    tokens_cached: int
    cpu_ms: int
    stored_bytes: int


@dataclass(frozen=True, slots=True)
class TenantPeriodUsageReport:
    """Comprehensive tenant usage, ledger, and budget posture report in integer micro-USD."""

    period: str
    direct_cost_micros: int
    shared_cost_micros: int
    adjustments_micros: int
    unrated_estimated_micros: int
    total_cost_micros: int
    monthly_limit_micros: int | None
    exceed_action: str | None
    degrade_model_alias: str | None
    features: tuple[FeatureUsageSummary, ...]


def _period_bounds(period: str) -> tuple[datetime, datetime]:
    year_str, month_str = period.split("-")
    year = int(year_str)
    month = int(month_str)
    start = datetime(year, month, 1, tzinfo=UTC)
    end = (
        datetime(year + 1, 1, 1, tzinfo=UTC)
        if month == 12
        else datetime(year, month + 1, 1, tzinfo=UTC)
    )
    return start, end


async def get_tenant_period_usage_report(
    session: AsyncSession,
    *,
    period: str | None = None,
) -> TenantPeriodUsageReport:
    """Query caller tenant's period usage, ledger breakdown, and active budget threshold."""
    tenant_id = require_tenant_id()
    resolved_period = period or current_billing_period()
    start_dt, end_dt = _period_bounds(resolved_period)

    feature_rows = (
        await session.execute(
            select(
                UsageEvent.feature,
                func.coalesce(func.sum(UsageEvent.requests_count), 0).label("reqs"),
                func.coalesce(func.sum(UsageEvent.tokens_in), 0).label("t_in"),
                func.coalesce(func.sum(UsageEvent.tokens_out), 0).label("t_out"),
                func.coalesce(func.sum(UsageEvent.tokens_cached), 0).label("t_cached"),
                func.coalesce(func.sum(UsageEvent.cpu_ms), 0).label("cpu"),
                func.coalesce(func.sum(UsageEvent.stored_bytes), 0).label("stored"),
            )
            .where(
                UsageEvent.tenant_id == tenant_id,
                UsageEvent.occurred_at >= start_dt,
                UsageEvent.occurred_at < end_dt,
            )
            .group_by(UsageEvent.feature)
            .order_by(UsageEvent.feature.asc())
        )
    ).all()

    ledger_rows = (
        await session.execute(
            select(
                CostLedger.entry_kind,
                func.coalesce(func.sum(CostLedger.amount_micros), 0).label("amt"),
            )
            .where(
                CostLedger.tenant_id == tenant_id,
                CostLedger.period == resolved_period,
            )
            .group_by(CostLedger.entry_kind)
        )
    ).all()

    direct_micros = 0
    shared_micros = 0
    adj_micros = 0
    for row in ledger_rows:
        amt = int(row.amt)
        if row.entry_kind == "charge":
            direct_micros += amt
        elif row.entry_kind == "shared_allocation":
            shared_micros += amt
        elif row.entry_kind == "adjustment":
            adj_micros += amt

    auth_spend = await compute_authoritative_period_spend(session, period=resolved_period)
    unrated_est = max(0, auth_spend - (direct_micros + adj_micros))

    budget = (
        await session.execute(select(TenantBudget).where(TenantBudget.tenant_id == tenant_id))
    ).scalar_one_or_none()

    features = tuple(
        FeatureUsageSummary(
            feature=str(row.feature),
            requests_count=int(row.reqs),
            tokens_in=int(row.t_in),
            tokens_out=int(row.t_out),
            tokens_cached=int(row.t_cached),
            cpu_ms=int(row.cpu),
            stored_bytes=int(row.stored),
        )
        for row in feature_rows
    )

    return TenantPeriodUsageReport(
        period=resolved_period,
        direct_cost_micros=direct_micros,
        shared_cost_micros=shared_micros,
        adjustments_micros=adj_micros,
        unrated_estimated_micros=unrated_est,
        total_cost_micros=direct_micros + shared_micros + adj_micros + unrated_est,
        monthly_limit_micros=int(budget.monthly_limit_micros) if budget else None,
        exceed_action=budget.exceed_action if budget else None,
        degrade_model_alias=budget.degrade_model_alias if budget else None,
        features=features,
    )


async def get_closed_monthly_statement(
    session: AsyncSession,
    *,
    period: str,
) -> MonthlyStatement | None:
    """Retrieve a frozen monthly statement for the caller tenant under FORCE RLS."""
    tenant_id = require_tenant_id()
    return (
        await session.execute(
            select(MonthlyStatement).where(
                MonthlyStatement.tenant_id == tenant_id,
                MonthlyStatement.period == period,
            )
        )
    ).scalar_one_or_none()


async def list_closed_monthly_statements(session: AsyncSession) -> list[MonthlyStatement]:
    """List closed monthly statements for the caller tenant under FORCE RLS."""
    tenant_id = require_tenant_id()
    return list(
        (
            await session.execute(
                select(MonthlyStatement)
                .where(MonthlyStatement.tenant_id == tenant_id)
                .order_by(MonthlyStatement.period.desc())
            )
        )
        .scalars()
        .all()
    )
