"""Hot-path Redis spend counters reconciled against Postgres ledger and budget policies."""

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast
from uuid import UUID, uuid4

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.tenancy import require_tenant_id
from aegis.cost.rating import compute_token_cost_micros, lookup_effective_rate
from aegis.db.models import CostLedger, TenantBudget, UsageEvent
from aegis.db.repositories import AuditLogRepository

logger = logging.getLogger("aegis.cost.budgets")

_REDIS_BUDGET_TTL_SECONDS = 35 * 86_400


@dataclass(frozen=True, slots=True)
class BudgetEvaluation:
    """Result of Stage 5 hot-path budget gate evaluation (strictly integer micro-USD)."""

    allowed: bool
    degraded: bool
    effective_model_alias: str
    spend_micros: int
    limit_micros: int
    threshold_pct: int
    period: str
    emit_alert_80: bool
    emit_alert_100: bool


def current_billing_period(now: datetime | None = None) -> str:
    """Return canonical YYYY-MM UTC billing period string."""
    ts = now or datetime.now(UTC)
    return ts.astimezone(UTC).strftime("%Y-%m")


def budget_redis_key(tenant_id: UUID, period: str) -> str:
    """Return tenant-scoped Redis key caching live monthly spend in micro-USD."""
    return f"aegis:budget:spend:{tenant_id}:{period}"


async def _redis_get_int(redis: Redis | None, key: str) -> int | None:
    if redis is None:
        return None
    try:
        raw = await asyncio.wait_for(redis.get(key), timeout=1)
        if raw is None:
            return None
        parsed = int(raw)
        return parsed if parsed >= 0 else None
    except (RedisError, TimeoutError, OSError, ValueError, TypeError):
        return None


async def _redis_set_int(redis: Redis | None, key: str, value: int) -> None:
    if redis is None:
        return
    try:
        await asyncio.wait_for(
            redis.set(key, str(max(0, value)), ex=_REDIS_BUDGET_TTL_SECONDS),
            timeout=1,
        )
    except (RedisError, TimeoutError, OSError):
        logger.warning("redis_budget_set_failed")


async def increment_redis_spend(
    redis: Redis | None,
    *,
    tenant_id: UUID,
    period: str,
    delta_micros: int,
) -> int | None:
    """Atomically increment Redis monthly spend counter when delta_micros != 0."""
    if redis is None or delta_micros == 0:
        return None
    key = budget_redis_key(tenant_id, period)
    try:
        new_val = int(await asyncio.wait_for(redis.incrby(key, delta_micros), timeout=1))
        await asyncio.wait_for(redis.expire(key, _REDIS_BUDGET_TTL_SECONDS), timeout=1)
        return new_val
    except (RedisError, TimeoutError, OSError):
        logger.warning("redis_budget_incr_failed")
        return None


async def compute_authoritative_period_spend(
    session: AsyncSession,
    *,
    period: str,
) -> int:
    """Compute exact integer micro-USD spend from ledger charges/adjustments + unrated events."""
    tenant_id = require_tenant_id()
    ledger_sum = int(
        (
            await session.execute(
                select(func.coalesce(func.sum(CostLedger.amount_micros), 0)).where(
                    CostLedger.tenant_id == tenant_id,
                    CostLedger.period == period,
                    CostLedger.entry_kind.in_(("charge", "adjustment")),
                )
            )
        ).scalar_one()
    )

    year_str, month_str = period.split("-")
    year = int(year_str)
    month = int(month_str)
    start_dt = datetime(year, month, 1, tzinfo=UTC)
    end_dt = (
        datetime(year + 1, 1, 1, tzinfo=UTC)
        if month == 12
        else datetime(year, month + 1, 1, tzinfo=UTC)
    )

    rated_ids_subq = select(CostLedger.usage_event_id).where(
        CostLedger.tenant_id == tenant_id,
        CostLedger.usage_event_id.is_not(None),
        CostLedger.entry_kind == "charge",
    )
    unrated_events = (
        await session.execute(
            select(UsageEvent).where(
                UsageEvent.tenant_id == tenant_id,
                UsageEvent.occurred_at >= start_dt,
                UsageEvent.occurred_at < end_dt,
                ~UsageEvent.id.in_(rated_ids_subq),
            )
        )
    ).scalars()

    unrated_micros = 0
    for ev in unrated_events:
        rate = await lookup_effective_rate(
            session,
            provider=ev.provider,
            model=ev.model,
            feature=ev.feature,
            occurred_at=ev.occurred_at,
        )
        if rate is not None:
            unrated_micros += compute_token_cost_micros(
                tokens_in=int(ev.tokens_in),
                tokens_out=int(ev.tokens_out),
                tokens_cached=int(ev.tokens_cached),
                rate=rate,
            )

    return max(0, ledger_sum + unrated_micros)


async def reconcile_redis_spend(
    session: AsyncSession,
    redis: Redis | None,
    *,
    period: str | None = None,
) -> int:
    """Reconcile cached Redis spend counter with authoritative Postgres ledger + outbox."""
    tenant_id = require_tenant_id()
    resolved_period = period or current_billing_period()
    authoritative = await compute_authoritative_period_spend(session, period=resolved_period)
    await _redis_set_int(redis, budget_redis_key(tenant_id, resolved_period), authoritative)
    return authoritative


async def upsert_tenant_budget(
    session: AsyncSession,
    *,
    monthly_limit_micros: int,
    alert_threshold_pct: int = 80,
    exceed_action: str = "block",
    degrade_model_alias: str = "fast",
    updated_by_user_id: UUID | None = None,
) -> TenantBudget:
    """Create or update the active tenant's monthly integer micro-USD budget policy."""
    tenant_id = require_tenant_id()
    if monthly_limit_micros < 0:
        raise ValueError("monthly_limit_micros must be >= 0.")
    if not 1 <= alert_threshold_pct <= 100:
        raise ValueError("alert_threshold_pct must be between 1 and 100.")
    if exceed_action not in {"block", "degrade"}:
        raise ValueError("exceed_action must be 'block' or 'degrade'.")

    stmt = (
        pg_insert(TenantBudget)
        .values(
            id=uuid4(),
            tenant_id=tenant_id,
            monthly_limit_micros=monthly_limit_micros,
            alert_threshold_pct=alert_threshold_pct,
            exceed_action=exceed_action,
            degrade_model_alias=degrade_model_alias,
            updated_by_user_id=updated_by_user_id,
        )
        .on_conflict_do_update(
            constraint="uq_tenant_budgets_tenant",
            set_={
                "monthly_limit_micros": monthly_limit_micros,
                "alert_threshold_pct": alert_threshold_pct,
                "exceed_action": exceed_action,
                "degrade_model_alias": degrade_model_alias,
                "updated_by_user_id": updated_by_user_id,
            },
        )
        .returning(TenantBudget)
    )
    row = (await session.execute(stmt)).scalar_one()
    budget_cache = cast(
        dict[UUID, TenantBudget | None],
        session.info.setdefault("_aegis_budget_cache", {}),
    )
    budget_cache[tenant_id] = row
    return row


async def get_tenant_budget(session: AsyncSession) -> TenantBudget | None:
    """Load the active tenant's budget policy under FORCE RLS."""
    tenant_id = require_tenant_id()
    budget_cache = cast(
        dict[UUID, TenantBudget | None],
        session.info.setdefault("_aegis_budget_cache", {}),
    )
    if tenant_id in budget_cache:
        return budget_cache[tenant_id]
    row = (
        await session.execute(select(TenantBudget).where(TenantBudget.tenant_id == tenant_id))
    ).scalar_one_or_none()
    budget_cache[tenant_id] = row
    return row


async def record_budget_alert_event(
    session: AsyncSession,
    *,
    actor: str,
    alert_kind: str,
    period: str,
    spend_micros: int,
    limit_micros: int,
    exceed_action: str,
    trace_id: str | None = None,
) -> None:
    """Record non-PII budget threshold/exceeded event in audit_log and platform.cost_alerts."""
    tenant_id = require_tenant_id()
    action_name = "budget.threshold_80" if alert_kind == "budget_80" else "budget.exceeded"
    severity = "warning" if alert_kind == "budget_80" else "high"
    await AuditLogRepository.append_event(
        session,
        actor=actor,
        action=action_name,
        resource=f"budget:{period}",
        trace_id=trace_id,
        metadata={
            "period": period,
            "spend_micros": spend_micros,
            "limit_micros": limit_micros,
            "exceed_action": exceed_action,
        },
    )
    await session.execute(
        text(
            "SELECT platform.fn_record_cost_alert("
            ":aid, :tid, :kind, :period, :severity, :metric, :threshold)"
        ),
        {
            "aid": uuid4(),
            "tid": tenant_id,
            "kind": alert_kind,
            "period": period,
            "severity": severity,
            "metric": spend_micros,
            "threshold": limit_micros,
        },
    )


async def evaluate_budget_gate(
    session: AsyncSession,
    redis: Redis | None,
    *,
    requested_model_alias: str,
    period: str | None = None,
) -> BudgetEvaluation:
    """Evaluate Stage 5 hot-path monthly budget status using Redis reconciled with ledger."""
    tenant_id = require_tenant_id()
    resolved_period = period or current_billing_period()
    budget = await get_tenant_budget(session)
    if budget is None or budget.monthly_limit_micros <= 0:
        return BudgetEvaluation(
            allowed=True,
            degraded=False,
            effective_model_alias=requested_model_alias,
            spend_micros=0,
            limit_micros=0,
            threshold_pct=80,
            period=resolved_period,
            emit_alert_80=False,
            emit_alert_100=False,
        )

    limit_micros = int(budget.monthly_limit_micros)
    threshold_pct = int(budget.alert_threshold_pct)
    cached_spend = await _redis_get_int(redis, budget_redis_key(tenant_id, resolved_period))

    if cached_spend is None:
        spend_micros = await reconcile_redis_spend(session, redis, period=resolved_period)
    elif cached_spend * 100 >= limit_micros * threshold_pct:
        # Reconcile at threshold/limit boundaries against authoritative ledger + outbox.
        spend_micros = await reconcile_redis_spend(session, redis, period=resolved_period)
    else:
        spend_micros = cached_spend

    hit_80 = spend_micros * 100 >= limit_micros * threshold_pct
    hit_100 = spend_micros >= limit_micros
    emit_alert_80 = hit_80 and budget.last_alert_period != resolved_period
    emit_alert_100 = hit_100 and (
        budget.exceed_action == "block" or budget.last_exceeded_period != resolved_period
    )

    if hit_100 and budget.exceed_action == "degrade":
        return BudgetEvaluation(
            allowed=True,
            degraded=True,
            effective_model_alias=budget.degrade_model_alias,
            spend_micros=spend_micros,
            limit_micros=limit_micros,
            threshold_pct=threshold_pct,
            period=resolved_period,
            emit_alert_80=emit_alert_80,
            emit_alert_100=emit_alert_100,
        )
    if hit_100:
        return BudgetEvaluation(
            allowed=False,
            degraded=False,
            effective_model_alias=requested_model_alias,
            spend_micros=spend_micros,
            limit_micros=limit_micros,
            threshold_pct=threshold_pct,
            period=resolved_period,
            emit_alert_80=emit_alert_80,
            emit_alert_100=emit_alert_100,
        )
    return BudgetEvaluation(
        allowed=True,
        degraded=False,
        effective_model_alias=requested_model_alias,
        spend_micros=spend_micros,
        limit_micros=limit_micros,
        threshold_pct=threshold_pct,
        period=resolved_period,
        emit_alert_80=emit_alert_80,
        emit_alert_100=False,
    )


async def apply_budget_post_call(
    session: AsyncSession,
    redis: Redis | None,
    *,
    actor: str,
    delta_micros: int,
    period: str | None = None,
    trace_id: str | None = None,
    pre_incremented_spend: int | None = None,
) -> None:
    """Update Redis spend counter post-call and emit 80% crossing alert once per period."""
    tenant_id = require_tenant_id()
    resolved_period = period or current_billing_period()
    if pre_incremented_spend is not None:
        updated: int | None = pre_incremented_spend
    elif delta_micros > 0:
        updated = await increment_redis_spend(
            redis,
            tenant_id=tenant_id,
            period=resolved_period,
            delta_micros=delta_micros,
        )
        if updated is None:
            updated = await reconcile_redis_spend(session, redis, period=resolved_period)
    else:
        updated = await _redis_get_int(redis, budget_redis_key(tenant_id, resolved_period))

    budget = await get_tenant_budget(session)
    if budget is None or budget.monthly_limit_micros <= 0:
        return

    spend_micros = (
        updated
        if updated is not None
        else await compute_authoritative_period_spend(session, period=resolved_period)
    )
    limit_micros = int(budget.monthly_limit_micros)
    threshold_pct = int(budget.alert_threshold_pct)
    if spend_micros * 100 >= limit_micros * threshold_pct and (
        budget.last_alert_period != resolved_period
    ):
        budget.last_alert_period = resolved_period
        await record_budget_alert_event(
            session,
            actor=actor,
            alert_kind="budget_80",
            period=resolved_period,
            spend_micros=spend_micros,
            limit_micros=limit_micros,
            exceed_action=budget.exceed_action,
            trace_id=trace_id,
        )
