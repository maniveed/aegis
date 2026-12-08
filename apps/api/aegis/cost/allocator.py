"""Deterministic largest-remainder shared infrastructure cost allocator (pure integer math)."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegis.core.tenancy import tenant_session_scope
from aegis.db.models import (
    CostDailyAggregate,
    CostLedger,
    InfraCostPool,
    SharedCostAllocation,
)

_BYTES_PER_MIB = 1_048_576


@dataclass(frozen=True, slots=True)
class PoolWeights:
    """Integer multipliers weighting requests, CPU-ms, stored MiB, and tokens."""

    requests: int = 1
    cpu_ms: int = 1
    stored_mib: int = 1
    tokens: int = 1


@dataclass(frozen=True, slots=True)
class TenantUsageMetrics:
    """Aggregated non-negative tenant infrastructure consumption counters for a period."""

    tenant_id: UUID
    requests: int
    cpu_ms: int
    stored_bytes: int
    tokens: int


def compute_composite_weight(metrics: TenantUsageMetrics, weights: PoolWeights) -> int:
    """Compute deterministic non-negative integer weight across requests, CPU, storage, tokens."""
    if metrics.requests < 0 or metrics.cpu_ms < 0 or metrics.stored_bytes < 0 or metrics.tokens < 0:
        raise ValueError("Usage metrics must be non-negative.")
    stored_mib = (
        (metrics.stored_bytes + (_BYTES_PER_MIB - 1)) // _BYTES_PER_MIB
        if metrics.stored_bytes > 0
        else 0
    )
    return (
        metrics.requests * weights.requests
        + metrics.cpu_ms * weights.cpu_ms
        + stored_mib * weights.stored_mib
        + metrics.tokens * weights.tokens
    )


def allocate_pool_largest_remainder(
    *,
    pool_micros: int,
    tenant_weights: Mapping[UUID, int],
) -> dict[UUID, int]:
    """Allocate pool_micros across tenants so sum(shares.values()) == pool_micros exactly."""
    if pool_micros < 0:
        raise ValueError("pool_micros must be non-negative.")
    sorted_ids = sorted(tenant_weights.keys(), key=lambda tid: str(tid))
    if not sorted_ids:
        if pool_micros == 0:
            return {}
        raise ValueError("Cannot allocate a non-zero cost pool with zero tenants.")

    for tid in sorted_ids:
        if tenant_weights[tid] < 0:
            raise ValueError("Tenant allocation weights must be non-negative.")

    if pool_micros == 0:
        return {tid: 0 for tid in sorted_ids}

    total_weight = sum(tenant_weights[tid] for tid in sorted_ids)
    if total_weight <= 0:
        raise ValueError("Cannot allocate a non-zero cost pool when total weight is zero.")

    shares: dict[UUID, int] = {}
    remainders: list[tuple[int, str, UUID]] = []
    allocated_base = 0

    for tid in sorted_ids:
        weight = tenant_weights[tid]
        product = pool_micros * weight
        base = product // total_weight
        rem = product % total_weight
        shares[tid] = base
        allocated_base += base
        remainders.append((rem, str(tid), tid))

    leftover = pool_micros - allocated_base
    remainders.sort(key=lambda item: (-item[0], item[1]))
    for idx in range(leftover):
        _, _, tid = remainders[idx]
        shares[tid] += 1

    return shares


def _period_date_bounds(period: str) -> tuple[datetime, datetime]:
    year_str, month_str = period.split("-")
    year = int(year_str)
    month = int(month_str)
    start = datetime(year, month, 1, tzinfo=UTC)
    if month == 12:
        end = datetime(year + 1, 1, 1, tzinfo=UTC)
    else:
        end = datetime(year, month + 1, 1, tzinfo=UTC)
    return start, end


async def allocate_shared_pool_platform(
    platform_session: AsyncSession,
    *,
    period: str,
    pool_name: str,
    pool_micros: int,
    weights: PoolWeights | None = None,
) -> tuple[InfraCostPool, dict[UUID, int]]:
    """Persist pool definition, compute largest-remainder shares, and store platform allocations."""
    resolved_weights = weights or PoolWeights()
    pool = (
        await platform_session.execute(
            select(InfraCostPool).where(
                InfraCostPool.period == period,
                InfraCostPool.pool_name == pool_name,
            )
        )
    ).scalar_one_or_none()
    if pool is None:
        pool = InfraCostPool(
            period=period,
            pool_name=pool_name,
            pool_micros=pool_micros,
            weight_requests=resolved_weights.requests,
            weight_cpu_ms=resolved_weights.cpu_ms,
            weight_stored_mib=resolved_weights.stored_mib,
            weight_tokens=resolved_weights.tokens,
        )
        platform_session.add(pool)
        await platform_session.flush()
    else:
        existing_allocs = list(
            (
                await platform_session.execute(
                    select(SharedCostAllocation).where(SharedCostAllocation.pool_id == pool.id)
                )
            )
            .scalars()
            .all()
        )
        if existing_allocs and pool.pool_micros == pool_micros:
            return pool, {row.tenant_id: int(row.allocated_micros) for row in existing_allocs}

    start_dt, end_dt = _period_date_bounds(period)
    agg_rows = (
        await platform_session.execute(
            select(
                CostDailyAggregate.tenant_id,
                func.coalesce(func.sum(CostDailyAggregate.requests_count), 0).label("reqs"),
                func.coalesce(func.sum(CostDailyAggregate.cpu_ms), 0).label("cpu"),
                func.coalesce(func.sum(CostDailyAggregate.stored_bytes), 0).label("storage"),
                func.coalesce(
                    func.sum(
                        CostDailyAggregate.tokens_in
                        + CostDailyAggregate.tokens_out
                        + CostDailyAggregate.tokens_cached
                    ),
                    0,
                ).label("tokens"),
            )
            .where(
                CostDailyAggregate.day_utc >= start_dt.date(),
                CostDailyAggregate.day_utc < end_dt.date(),
            )
            .group_by(CostDailyAggregate.tenant_id)
        )
    ).all()

    weight_map: dict[UUID, int] = {}
    for row in agg_rows:
        metrics = TenantUsageMetrics(
            tenant_id=row.tenant_id,
            requests=int(row.reqs),
            cpu_ms=int(row.cpu),
            stored_bytes=int(row.storage),
            tokens=int(row.tokens),
        )
        weight_map[row.tenant_id] = compute_composite_weight(metrics, resolved_weights)

    if not weight_map:
        return pool, {}

    if sum(weight_map.values()) == 0 and pool_micros > 0:
        weight_map = {tid: 1 for tid in weight_map}

    shares = allocate_pool_largest_remainder(
        pool_micros=pool_micros,
        tenant_weights=weight_map,
    )
    for tid, alloc_micros in shares.items():
        alloc_stmt = (
            pg_insert(SharedCostAllocation)
            .values(
                id=uuid4(),
                pool_id=pool.id,
                tenant_id=tid,
                period=period,
                weight_value=weight_map[tid],
                allocated_micros=alloc_micros,
            )
            .on_conflict_do_nothing(index_elements=["pool_id", "tenant_id"])
        )
        await platform_session.execute(alloc_stmt)

    pool.allocated_at = datetime.now(UTC)
    await platform_session.flush()
    return pool, shares


async def post_shared_allocations_to_ledgers(
    app_session_factory: async_sessionmaker[AsyncSession],
    *,
    pool_id: UUID,
    pool_name: str,
    period: str,
    shares: Mapping[UUID, int],
) -> int:
    """Write idempotent shared_allocation ledger rows per tenant inside FORCE RLS."""
    _, end_dt = _period_date_bounds(period)
    posted_at = end_dt.replace(day=1)
    # Anchor posted_at inside the target period so monthly triggers/close align cleanly.
    year_str, month_str = period.split("-")
    posted_at = datetime(int(year_str), int(month_str), 28, 23, 59, 59, tzinfo=UTC)
    reason_key = f"pool:{pool_id}"
    written = 0

    for tenant_id in sorted(shares.keys(), key=lambda tid: str(tid)):
        alloc_micros = shares[tenant_id]
        async with tenant_session_scope(app_session_factory, tenant_id=tenant_id) as t_session:
            stmt = (
                pg_insert(CostLedger)
                .values(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    usage_event_id=None,
                    adjusts_ledger_id=None,
                    entry_kind="shared_allocation",
                    feature="shared_infra",
                    period=period,
                    provider="platform",
                    model=pool_name[:128],
                    price_book_id=None,
                    amount_micros=alloc_micros,
                    currency="USD",
                    reason=reason_key,
                    posted_at=posted_at,
                )
                .on_conflict_do_nothing(
                    index_elements=["tenant_id", "period", "reason"],
                    index_where=text("entry_kind = 'shared_allocation' AND reason IS NOT NULL"),
                )
                .returning(CostLedger.id)
            )
            row_id = (await t_session.execute(stmt)).scalar_one_or_none()
            if row_id is not None:
                written += 1
    return written
