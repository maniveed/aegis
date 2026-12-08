"""Pure-integer EWMA hourly spend anomaly detector (alerts when z > 3)."""

import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.tenancy import require_tenant_id
from aegis.db.models import CostAlert, CostLedger
from aegis.db.repositories import AuditLogRepository

_BPS_SCALE = 10_000


@dataclass(frozen=True, slots=True)
class AnomalyFinding:
    """Hourly spend EWMA evaluation metrics scaled exclusively in integers."""

    tenant_id: UUID
    current_hour_micros: int
    ewma_micros: int
    std_micros: int
    z_milli: int
    exceeds_z3: bool


def evaluate_hourly_spend_ewma(
    *,
    tenant_id: UUID,
    baseline_hours_micros: Sequence[int],
    current_hour_micros: int,
    alpha_bps: int = 2_000,
    min_std_micros: int = 1_000,
) -> AnomalyFinding:
    """Evaluate current_hour_micros against baseline hourly EWMA; flag z > 3 cleanly."""
    if len(baseline_hours_micros) < 2:
        raise ValueError("At least 2 baseline hours are required for EWMA anomaly detection.")
    if alpha_bps <= 0 or alpha_bps >= _BPS_SCALE:
        raise ValueError("alpha_bps must lie strictly between 0 and 10000.")

    ewma = int(baseline_hours_micros[0])
    ewmvar = 0
    one_minus = _BPS_SCALE - alpha_bps

    for val in baseline_hours_micros[1:]:
        diff_prev = int(val) - ewma
        ewma = (one_minus * ewma + alpha_bps * int(val)) // _BPS_SCALE
        ewmvar = (one_minus * ewmvar + alpha_bps * diff_prev * diff_prev) // _BPS_SCALE

    floor_std = max(min_std_micros, ewma // 10 if ewma > 0 else min_std_micros)
    eff_var = max(ewmvar, floor_std * floor_std)
    std_micros = max(1, math.isqrt(eff_var))
    delta = current_hour_micros - ewma
    exceeds_z3 = delta > 0 and (delta * delta > 9 * eff_var)
    z_milli = (delta * 1_000) // std_micros if delta >= 0 else -((-delta * 1_000) // std_micros)

    return AnomalyFinding(
        tenant_id=tenant_id,
        current_hour_micros=current_hour_micros,
        ewma_micros=ewma,
        std_micros=std_micros,
        z_milli=z_milli,
        exceeds_z3=exceeds_z3,
    )


async def detect_tenant_hourly_anomaly(
    session: AsyncSession,
    *,
    reference_time: datetime | None = None,
    lookback_hours: int = 24,
) -> AnomalyFinding | None:
    """Inspect recent hourly ledger buckets for the active tenant and emit alert if z > 3."""
    tenant_id = require_tenant_id()
    now = (reference_time or datetime.now(UTC)).replace(minute=0, second=0, microsecond=0)
    window_start = now - timedelta(hours=lookback_hours)

    hour_col = func.date_trunc("hour", CostLedger.posted_at)
    rows = (
        await session.execute(
            select(
                hour_col.label("hour_bucket"),
                func.coalesce(func.sum(CostLedger.amount_micros), 0).label("total_micros"),
            )
            .where(
                CostLedger.tenant_id == tenant_id,
                CostLedger.entry_kind.in_(("charge", "adjustment")),
                CostLedger.posted_at >= window_start,
                CostLedger.posted_at < now + timedelta(hours=1),
            )
            .group_by(hour_col)
        )
    ).all()

    buckets: dict[datetime, int] = {
        row.hour_bucket.astimezone(UTC).replace(minute=0, second=0, microsecond=0): int(
            row.total_micros
        )
        for row in rows
        if row.hour_bucket is not None
    }
    baseline = [
        buckets.get(now - timedelta(hours=offset), 0) for offset in range(lookback_hours, 0, -1)
    ]
    current_val = buckets.get(now, 0)
    if sum(baseline) == 0 and current_val == 0:
        return None

    finding = evaluate_hourly_spend_ewma(
        tenant_id=tenant_id,
        baseline_hours_micros=baseline,
        current_hour_micros=current_val,
    )
    if finding.exceeds_z3:
        period = now.strftime("%Y-%m")
        await AuditLogRepository.append_event(
            session,
            actor="worker:cost-anomaly",
            action="cost.anomaly_zscore",
            resource=f"tenant:{tenant_id}",
            metadata={
                "period": period,
                "current_hour_micros": finding.current_hour_micros,
                "ewma_micros": finding.ewma_micros,
                "z_milli": finding.z_milli,
            },
        )
        await session.execute(
            text(
                "SELECT platform.fn_record_cost_alert("
                ":aid, :tid, 'anomaly_zscore', :period, 'warning', "
                ":metric, :threshold)"
            ),
            {
                "aid": uuid4(),
                "tid": tenant_id,
                "period": period,
                "metric": finding.z_milli,
                "threshold": 3_000,
            },
        )
    return finding


async def list_platform_cost_alerts(
    platform_session: AsyncSession,
    *,
    period: str | None = None,
    limit: int = 100,
) -> list[CostAlert]:
    """List non-PII cost/anomaly/reconciliation alerts via aegis_platform."""
    stmt = select(CostAlert).order_by(CostAlert.created_at.desc()).limit(limit)
    if period is not None:
        stmt = (
            select(CostAlert)
            .where(CostAlert.period == period)
            .order_by(CostAlert.created_at.desc())
            .limit(limit)
        )
    return list((await platform_session.execute(stmt)).scalars().all())
