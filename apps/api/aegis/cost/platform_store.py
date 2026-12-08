"""Platform-schema cost aggregate queries executed exclusively under aegis_platform."""

from dataclasses import dataclass
from datetime import UTC, date, datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.db.models import CostDailyAggregate, InfraCostPool, PriceBook, Tenant


@dataclass(frozen=True, slots=True)
class PlatformTenantCostRow:
    """Content-free per-tenant monthly cost aggregate read from platform.cost_daily_aggregates."""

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


async def query_platform_monthly_costs(
    platform_session: AsyncSession,
    *,
    period: str | None = None,
) -> list[PlatformTenantCostRow]:
    """Query non-PII tenant cost aggregates across platform schema without touching app.*."""
    period_col = func.to_char(CostDailyAggregate.day_utc, "YYYY-MM")
    stmt = (
        select(
            CostDailyAggregate.tenant_id,
            Tenant.slug,
            Tenant.name,
            period_col.label("period"),
            func.coalesce(func.sum(CostDailyAggregate.requests_count), 0).label("reqs"),
            func.coalesce(func.sum(CostDailyAggregate.tokens_in), 0).label("t_in"),
            func.coalesce(func.sum(CostDailyAggregate.tokens_out), 0).label("t_out"),
            func.coalesce(func.sum(CostDailyAggregate.tokens_cached), 0).label("t_cached"),
            func.coalesce(func.sum(CostDailyAggregate.cpu_ms), 0).label("cpu_ms"),
            func.coalesce(func.sum(CostDailyAggregate.stored_bytes), 0).label("stored_bytes"),
            func.coalesce(func.sum(CostDailyAggregate.direct_cost_micros), 0).label("direct"),
            func.coalesce(func.sum(CostDailyAggregate.adjustment_micros), 0).label("adj"),
            func.coalesce(func.sum(CostDailyAggregate.shared_cost_micros), 0).label("shared"),
        )
        .join(Tenant, Tenant.id == CostDailyAggregate.tenant_id)
        .group_by(CostDailyAggregate.tenant_id, Tenant.slug, Tenant.name, period_col)
        .order_by(period_col.desc(), Tenant.slug.asc())
    )
    if period is not None:
        stmt = stmt.having(period_col == period)

    rows = (await platform_session.execute(stmt)).all()
    return [
        PlatformTenantCostRow(
            tenant_id=row.tenant_id,
            tenant_slug=str(row.slug),
            tenant_name=str(row.name),
            period=str(row.period),
            requests_count=int(row.reqs),
            tokens_in=int(row.t_in),
            tokens_out=int(row.t_out),
            tokens_cached=int(row.t_cached),
            cpu_ms=int(row.cpu_ms),
            stored_bytes=int(row.stored_bytes),
            direct_cost_micros=int(row.direct),
            adjustment_micros=int(row.adj),
            shared_cost_micros=int(row.shared),
            total_cost_micros=int(row.direct) + int(row.adj) + int(row.shared),
        )
        for row in rows
    ]


async def list_price_book(platform_session: AsyncSession) -> list[PriceBook]:
    """Return effective-dated price book entries managed in platform schema."""
    return list(
        (
            await platform_session.execute(
                select(PriceBook).order_by(
                    PriceBook.provider.asc(),
                    PriceBook.model.asc(),
                    PriceBook.feature.asc(),
                    PriceBook.effective_from.desc(),
                )
            )
        )
        .scalars()
        .all()
    )


async def list_infra_cost_pools(
    platform_session: AsyncSession,
    *,
    period: str | None = None,
) -> list[InfraCostPool]:
    """List shared infrastructure pools in platform schema."""
    stmt = select(InfraCostPool).order_by(
        InfraCostPool.period.desc(), InfraCostPool.pool_name.asc()
    )
    if period is not None:
        stmt = stmt.where(InfraCostPool.period == period)
    return list((await platform_session.execute(stmt)).scalars().all())


async def query_daily_cost_series(
    platform_session: AsyncSession,
    *,
    start_day: date | None = None,
) -> list[CostDailyAggregate]:
    """Return daily non-PII usage and cost series from platform.cost_daily_aggregates."""
    stmt = select(CostDailyAggregate).order_by(CostDailyAggregate.day_utc.asc())
    if start_day is not None:
        stmt = stmt.where(CostDailyAggregate.day_utc >= start_day)
    return list((await platform_session.execute(stmt)).scalars().all())


async def get_tenant_names_platform(
    platform_session: AsyncSession,
    *,
    target_tenant_id: UUID,
) -> tuple[str, str]:
    """Lookup (slug, name) for target_tenant_id from platform.tenants without app.* access."""
    row = (
        await platform_session.execute(
            select(Tenant.slug, Tenant.name).where(Tenant.id == target_tenant_id)
        )
    ).first()
    if row is None:
        return (str(target_tenant_id), str(target_tenant_id))
    return (str(row.slug), str(row.name))


def parse_period_utc_window(period: str) -> tuple[datetime, datetime]:
    """Parse YYYY-MM into inclusive start / exclusive end UTC timestamps."""
    year_str, month_str = period.split("-")
    year = int(year_str)
    month = int(month_str)
    if not 1 <= month <= 12:
        raise ValueError("Month must be between 01 and 12.")
    start = datetime(year, month, 1, tzinfo=UTC)
    end = (
        datetime(year + 1, 1, 1, tzinfo=UTC)
        if month == 12
        else datetime(year, month + 1, 1, tzinfo=UTC)
    )
    return start, end
