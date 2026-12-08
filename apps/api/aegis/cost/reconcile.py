"""Provider billing export reconciliation (>1% integer variance alerting)."""

from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.db.models import CostAlert, CostDailyAggregate

_BPS_SCALE = 10_000


@dataclass(frozen=True, slots=True)
class ProviderExportRow:
    """Single billed summary row exported from an upstream LLM provider."""

    provider: str
    model: str
    feature: str
    period: str
    reported_micros: int
    tokens_in: int = 0
    tokens_out: int = 0


@dataclass(frozen=True, slots=True)
class ReconciliationResult:
    """Exact integer micro-USD variance check against provider-reported totals."""

    provider: str
    period: str
    ledger_micros: int
    provider_micros: int
    variance_micros: int
    variance_bps: int
    alert_triggered: bool


def compare_ledger_vs_provider(
    *,
    provider: str,
    period: str,
    ledger_micros: int,
    provider_micros: int,
) -> ReconciliationResult:
    """Alert whenever |ledger - provider| exceeds 1% using pure integer cross-multiplication."""
    variance_micros = abs(ledger_micros - provider_micros)
    if provider_micros > 0:
        alert_triggered = variance_micros * 100 > provider_micros
        variance_bps = (variance_micros * _BPS_SCALE + (provider_micros // 2)) // provider_micros
    elif ledger_micros > 0:
        alert_triggered = True
        variance_bps = _BPS_SCALE
    else:
        alert_triggered = False
        variance_bps = 0

    return ReconciliationResult(
        provider=provider,
        period=period,
        ledger_micros=ledger_micros,
        provider_micros=provider_micros,
        variance_micros=variance_micros,
        variance_bps=variance_bps,
        alert_triggered=alert_triggered,
    )


async def generate_synthetic_mock_export(
    platform_session: AsyncSession,
    *,
    period: str,
    provider: str = "mock",
    inject_variance_bps: int = 0,
) -> list[ProviderExportRow]:
    """Build deterministic synthetic provider export rows for MockLLMProvider reconciliation."""
    rows = (
        await platform_session.execute(
            select(
                CostDailyAggregate.provider,
                CostDailyAggregate.model,
                CostDailyAggregate.feature,
                func.coalesce(func.sum(CostDailyAggregate.direct_cost_micros), 0).label("direct"),
                func.coalesce(func.sum(CostDailyAggregate.tokens_in), 0).label("t_in"),
                func.coalesce(func.sum(CostDailyAggregate.tokens_out), 0).label("t_out"),
            )
            .where(
                CostDailyAggregate.provider == provider,
                func.to_char(CostDailyAggregate.day_utc, "YYYY-MM") == period,
            )
            .group_by(
                CostDailyAggregate.provider,
                CostDailyAggregate.model,
                CostDailyAggregate.feature,
            )
            .order_by(CostDailyAggregate.model.asc(), CostDailyAggregate.feature.asc())
        )
    ).all()

    exports: list[ProviderExportRow] = []
    for row in rows:
        direct_micros = int(row.direct)
        adjusted = (direct_micros * (_BPS_SCALE + inject_variance_bps)) // _BPS_SCALE
        exports.append(
            ProviderExportRow(
                provider=str(row.provider),
                model=str(row.model),
                feature=str(row.feature),
                period=period,
                reported_micros=max(0, adjusted),
                tokens_in=int(row.t_in),
                tokens_out=int(row.t_out),
            )
        )
    return exports


async def reconcile_provider_export(
    platform_session: AsyncSession,
    *,
    period: str,
    export_rows: Sequence[ProviderExportRow],
) -> list[ReconciliationResult]:
    """Compare AEGIS platform direct costs vs provider export and emit >1% variance alerts."""
    provider_totals: dict[str, int] = {}
    for row in export_rows:
        if row.period != period:
            continue
        provider_totals[row.provider] = provider_totals.get(row.provider, 0) + max(
            0, row.reported_micros
        )

    ledger_rows = (
        await platform_session.execute(
            select(
                CostDailyAggregate.provider,
                func.coalesce(func.sum(CostDailyAggregate.direct_cost_micros), 0).label("direct"),
            )
            .where(func.to_char(CostDailyAggregate.day_utc, "YYYY-MM") == period)
            .group_by(CostDailyAggregate.provider)
        )
    ).all()
    ledger_totals: dict[str, int] = {
        str(row.provider): int(row.direct) for row in ledger_rows if row.provider != "platform"
    }

    all_providers = sorted(set(provider_totals.keys()) | set(ledger_totals.keys()))
    results: list[ReconciliationResult] = []
    for prov in all_providers:
        res = compare_ledger_vs_provider(
            provider=prov,
            period=period,
            ledger_micros=ledger_totals.get(prov, 0),
            provider_micros=provider_totals.get(prov, 0),
        )
        results.append(res)
        if res.alert_triggered:
            platform_session.add(
                CostAlert(
                    tenant_id=None,
                    alert_kind="provider_reconciliation",
                    period=period,
                    severity="warning",
                    metric_value=res.variance_bps,
                    threshold_value=100,
                    details_json={
                        "provider": prov,
                        "ledger_micros": res.ledger_micros,
                        "provider_micros": res.provider_micros,
                        "variance_micros": res.variance_micros,
                    },
                )
            )
    await platform_session.flush()
    return results
