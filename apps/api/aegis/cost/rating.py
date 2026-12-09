"""Integer micro-USD token rating, INSERT-only usage outbox, and append-only ledger helpers."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.telemetry import current_traceparent, start_safe_span
from aegis.core.tenancy import require_tenant_id
from aegis.db.models import CostLedger, UsageEvent

_MICROS_PER_UNIT = 1_000_000


@dataclass(frozen=True, slots=True)
class PriceRate:
    """Effective-dated integer micro-USD rates per 1M tokens."""

    price_book_id: UUID
    in_micros_per_1m: int
    out_micros_per_1m: int
    cached_micros_per_1m: int


def compute_token_cost_micros(
    *,
    tokens_in: int,
    tokens_out: int,
    tokens_cached: int,
    rate: PriceRate,
) -> int:
    """Compute exact ceiling integer micro-USD cost without floating-point arithmetic."""
    if tokens_in < 0 or tokens_out < 0 or tokens_cached < 0:
        raise ValueError("Token counts must be non-negative integers.")
    numerator = (
        tokens_in * rate.in_micros_per_1m
        + tokens_out * rate.out_micros_per_1m
        + tokens_cached * rate.cached_micros_per_1m
    )
    if numerator <= 0:
        return 0
    return (numerator + (_MICROS_PER_UNIT - 1)) // _MICROS_PER_UNIT


async def lookup_effective_rate(
    session: AsyncSession,
    *,
    provider: str,
    model: str,
    feature: str,
    occurred_at: datetime,
) -> PriceRate | None:
    """Resolve effective-dated price book row at occurred_at via SECURITY DEFINER lookup."""
    rate_cache = cast(
        dict[tuple[str, str, str, int], PriceRate | None],
        session.info.setdefault("_aegis_rate_cache", {}),
    )
    bucket = int(occurred_at.timestamp()) // 60
    cache_key = (provider, model, feature, bucket)
    if cache_key in rate_cache:
        return rate_cache[cache_key]

    row = (
        await session.execute(
            text(
                "SELECT price_book_id, in_micros_per_1m, out_micros_per_1m, cached_micros_per_1m "
                "FROM platform.fn_lookup_price_book(:provider, :model, :feature, :occurred_at)"
            ),
            {
                "provider": provider,
                "model": model,
                "feature": feature,
                "occurred_at": occurred_at,
            },
        )
    ).first()
    if row is None:
        rate_cache[cache_key] = None
        return None
    rate = PriceRate(
        price_book_id=row.price_book_id,
        in_micros_per_1m=int(row.in_micros_per_1m),
        out_micros_per_1m=int(row.out_micros_per_1m),
        cached_micros_per_1m=int(row.cached_micros_per_1m),
    )
    rate_cache[cache_key] = rate
    return rate


async def estimate_event_cost_micros(
    session: AsyncSession,
    *,
    provider: str,
    model: str,
    feature: str,
    tokens_in: int,
    tokens_out: int,
    tokens_cached: int,
    occurred_at: datetime | None = None,
) -> tuple[int, UUID | None]:
    """Compute micro-USD cost using the active price book; defaults cleanly to 0 if unpriced."""
    ts = occurred_at or datetime.now(UTC)
    rate = await lookup_effective_rate(
        session,
        provider=provider,
        model=model,
        feature=feature,
        occurred_at=ts,
    )
    if rate is None:
        return 0, None
    return (
        compute_token_cost_micros(
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            tokens_cached=tokens_cached,
            rate=rate,
        ),
        rate.price_book_id,
    )


async def record_usage_event(
    session: AsyncSession,
    *,
    request_id: str,
    feature: str,
    provider: str,
    model: str,
    model_alias: str = "fast",
    conversation_id: UUID | None = None,
    document_id: UUID | None = None,
    tokens_in: int = 0,
    tokens_out: int = 0,
    tokens_cached: int = 0,
    requests_count: int = 1,
    cpu_ms: int = 0,
    stored_bytes: int = 0,
    estimated: bool = False,
    occurred_at: datetime | None = None,
    traceparent: str | None = None,
) -> UUID | None:
    """Append an idempotent usage_events outbox row inside the active TenantContext."""
    tenant_id = require_tenant_id()
    ts = occurred_at or datetime.now(UTC)
    resolved_traceparent = traceparent if traceparent is not None else current_traceparent()
    event_id = uuid4()
    stmt = (
        pg_insert(UsageEvent)
        .values(
            id=event_id,
            tenant_id=tenant_id,
            request_id=request_id[:64],
            feature=feature,
            provider=provider,
            model=model,
            model_alias=model_alias,
            conversation_id=conversation_id,
            document_id=document_id,
            tokens_in=max(0, tokens_in),
            tokens_out=max(0, tokens_out),
            tokens_cached=max(0, tokens_cached),
            requests_count=max(0, requests_count),
            cpu_ms=max(0, cpu_ms),
            stored_bytes=max(0, stored_bytes),
            estimated=estimated,
            traceparent=resolved_traceparent[:128] if resolved_traceparent else None,
            occurred_at=ts,
        )
        .on_conflict_do_nothing(index_elements=["tenant_id", "request_id"])
        .returning(UsageEvent.id)
    )
    inserted_id = (await session.execute(stmt)).scalar_one_or_none()
    return inserted_id


async def rate_pending_usage_events(
    session: AsyncSession,
    *,
    batch_size: int = 500,
) -> int:
    """Rate unrated usage_events into append-only cost_ledger entries idempotently."""
    tenant_id = require_tenant_id()
    rated_subq = select(CostLedger.usage_event_id).where(
        CostLedger.tenant_id == tenant_id,
        CostLedger.usage_event_id.is_not(None),
        CostLedger.entry_kind == "charge",
    )
    pending_stmt = (
        select(UsageEvent)
        .where(
            UsageEvent.tenant_id == tenant_id,
            ~UsageEvent.id.in_(rated_subq),
        )
        .order_by(UsageEvent.occurred_at.asc(), UsageEvent.id.asc())
        .limit(batch_size)
    )
    pending_events = list((await session.execute(pending_stmt)).scalars().all())
    if not pending_events:
        return 0

    inserted = 0
    for ev in pending_events:
        with start_safe_span(
            "cost.rate_usage_event",
            parent_traceparent=ev.traceparent,
            attributes={
                "tenant.id": str(tenant_id),
                "request.id": ev.request_id,
                "cost.feature": ev.feature,
                "llm.provider": ev.provider,
                "llm.model": ev.model,
            },
        ) as span:
            rate = await lookup_effective_rate(
                session,
                provider=ev.provider,
                model=ev.model,
                feature=ev.feature,
                occurred_at=ev.occurred_at,
            )
            if rate is None:
                amount_micros = 0
                price_book_id: UUID | None = None
            else:
                amount_micros = compute_token_cost_micros(
                    tokens_in=int(ev.tokens_in),
                    tokens_out=int(ev.tokens_out),
                    tokens_cached=int(ev.tokens_cached),
                    rate=rate,
                )
                price_book_id = rate.price_book_id

            span.set_attribute("cost.micros", amount_micros)
            period = ev.occurred_at.astimezone(UTC).strftime("%Y-%m")
            charge_stmt = (
                pg_insert(CostLedger)
                .values(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    usage_event_id=ev.id,
                    entry_kind="charge",
                    feature=ev.feature,
                    period=period,
                    provider=ev.provider,
                    model=ev.model,
                    price_book_id=price_book_id,
                    amount_micros=amount_micros,
                    currency="USD",
                    reason="usage_rated",
                    posted_at=ev.occurred_at,
                )
                .on_conflict_do_nothing(
                    index_elements=["tenant_id", "usage_event_id"],
                    index_where=text("usage_event_id IS NOT NULL AND entry_kind = 'charge'"),
                )
                .returning(CostLedger.id)
            )
            row_id = (await session.execute(charge_stmt)).scalar_one_or_none()
            if row_id is not None:
                inserted += 1
    return inserted


async def append_cost_adjustment(
    session: AsyncSession,
    *,
    adjusts_ledger_id: UUID,
    amount_micros: int,
    reason: str,
) -> CostLedger:
    """Append an immutable signed adjustment referencing an existing ledger entry."""
    tenant_id = require_tenant_id()
    target = (
        await session.execute(
            select(CostLedger).where(
                CostLedger.tenant_id == tenant_id,
                CostLedger.id == adjusts_ledger_id,
            )
        )
    ).scalar_one_or_none()
    if target is None:
        raise ValueError(f"Referenced ledger entry {adjusts_ledger_id} does not exist for tenant.")

    adj = CostLedger(
        tenant_id=tenant_id,
        usage_event_id=None,
        adjusts_ledger_id=target.id,
        entry_kind="adjustment",
        feature=target.feature,
        period=target.period,
        provider=target.provider,
        model=target.model,
        price_book_id=target.price_book_id,
        amount_micros=amount_micros,
        currency=target.currency,
        reason=reason[:128],
        posted_at=datetime.now(UTC),
    )
    session.add(adj)
    await session.flush()
    return adj
