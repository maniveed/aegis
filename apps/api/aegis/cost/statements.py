"""Deterministic monthly close, SHA-256 checksums, and reproducible PDF statement writer."""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.tenancy import require_tenant_id
from aegis.db.models import CostLedger, MonthlyStatement, UsageEvent

_MICROS_SCALE = 1_000_000


def micros_to_usd_str(amount_micros: int) -> str:
    """Format signed integer micro-USD as exact 6-decimal USD string without float conversion."""
    negative = amount_micros < 0
    abs_val = -amount_micros if negative else amount_micros
    dollars = abs_val // _MICROS_SCALE
    fraction = abs_val % _MICROS_SCALE
    prefix = "-" if negative else ""
    return f"{prefix}${dollars}.{fraction:06d}"


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_statement_pdf_bytes(
    *,
    tenant_slug: str,
    tenant_name: str,
    tenant_id: UUID,
    period: str,
    direct_cost_micros: int,
    shared_cost_micros: int,
    adjustments_micros: int,
    total_cost_micros: int,
    total_requests: int,
    total_tokens: int,
    statement_sha256: str,
    line_items: Sequence[dict[str, object]],
) -> bytes:
    """Render deterministic single-page PDF-1.4 statement bytes cleanly parsable by pypdf."""
    period_compact = period.replace("-", "")
    creation_date = f"D:{period_compact}28235959Z"

    lines: list[tuple[str, int, str]] = [
        ("F2", 14, f"AEGIS Monthly Billing Statement - {period}"),
        ("F1", 10, f"Tenant: {tenant_name} ({tenant_slug})"),
        ("F1", 10, f"Tenant ID: {tenant_id}"),
        ("F1", 10, f"Period: {period}   Requests: {total_requests}   Tokens: {total_tokens}"),
        ("F2", 11, "Summary (Exact Integer Micro-USD)"),
        (
            "F1",
            10,
            f"  Direct Usage : {micros_to_usd_str(direct_cost_micros)} "
            f"({direct_cost_micros} micros)",
        ),
        (
            "F1",
            10,
            f"  Shared Pool  : {micros_to_usd_str(shared_cost_micros)} "
            f"({shared_cost_micros} micros)",
        ),
        (
            "F1",
            10,
            f"  Adjustments  : {micros_to_usd_str(adjustments_micros)} "
            f"({adjustments_micros} micros)",
        ),
        (
            "F2",
            11,
            f"  Total Due    : {micros_to_usd_str(total_cost_micros)} ({total_cost_micros} micros)",
        ),
        ("F2", 11, "Line Items"),
    ]
    for item in line_items[:22]:
        kind = str(item.get("entry_kind", ""))
        feat = str(item.get("feature", ""))
        prov = str(item.get("provider", ""))
        model = str(item.get("model", ""))
        amt = int(str(item.get("amount_micros", 0)))
        lines.append(
            (
                "F1",
                9,
                f"  [{kind}] {feat} / {prov} / {model}: {micros_to_usd_str(amt)} ({amt} micros)",
            )
        )
    lines.append(("F1", 8, f"Statement SHA-256: {statement_sha256}"))

    stream_cmds: list[str] = ["BT"]
    y_pos = 760
    for font_ref, font_size, line_text in lines:
        stream_cmds.append(f"/{font_ref} {font_size} Tf")
        stream_cmds.append(f"1 0 0 1 48 {y_pos} Tm ({_pdf_escape(line_text)}) Tj")
        y_pos -= 16
        if y_pos < 48:
            break
    stream_cmds.append("ET")
    stream_bytes = ("\n".join(stream_cmds) + "\n").encode("latin-1", errors="replace")

    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
        (
            f"6 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        ),
        (
            f"7 0 obj\n<< /Producer (AEGIS Cost Engine) "
            f"/CreationDate ({creation_date}) >>\nendobj\n"
        ).encode("ascii"),
    ]

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_start = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 7 0 R >>\n"
            f"startxref\n{xref_start}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


@dataclass(frozen=True, slots=True)
class StatementSnapshot:
    """Deterministic statement payload and digests prior to DB persistence."""

    statement_json: dict[str, object]
    statement_sha256: str
    pdf_bytes: bytes
    pdf_sha256: str
    direct_cost_micros: int
    shared_cost_micros: int
    adjustments_micros: int
    total_cost_micros: int
    total_requests: int
    total_tokens: int


def _period_date_bounds(period: str) -> tuple[datetime, datetime]:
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


async def build_statement_snapshot(
    session: AsyncSession,
    *,
    tenant_slug: str,
    tenant_name: str,
    period: str,
) -> StatementSnapshot:
    """Compute canonical line items, JSON checksum, and deterministic PDF for a period."""
    tenant_id = require_tenant_id()
    start_dt, end_dt = _period_date_bounds(period)

    ledger_rows = (
        await session.execute(
            select(
                CostLedger.entry_kind,
                CostLedger.feature,
                CostLedger.provider,
                CostLedger.model,
                func.coalesce(func.sum(CostLedger.amount_micros), 0).label("amount_micros"),
                func.count(CostLedger.id).label("entry_count"),
            )
            .where(
                CostLedger.tenant_id == tenant_id,
                CostLedger.period == period,
            )
            .group_by(
                CostLedger.entry_kind,
                CostLedger.feature,
                CostLedger.provider,
                CostLedger.model,
            )
            .order_by(
                CostLedger.entry_kind.asc(),
                CostLedger.feature.asc(),
                CostLedger.provider.asc(),
                CostLedger.model.asc(),
            )
        )
    ).all()

    usage_agg = (
        await session.execute(
            select(
                func.coalesce(func.sum(UsageEvent.requests_count), 0).label("reqs"),
                func.coalesce(
                    func.sum(
                        UsageEvent.tokens_in + UsageEvent.tokens_out + UsageEvent.tokens_cached
                    ),
                    0,
                ).label("tokens"),
            ).where(
                UsageEvent.tenant_id == tenant_id,
                UsageEvent.occurred_at >= start_dt,
                UsageEvent.occurred_at < end_dt,
            )
        )
    ).one()

    direct_micros = 0
    shared_micros = 0
    adj_micros = 0
    line_items: list[dict[str, object]] = []

    for row in ledger_rows:
        amt = int(row.amount_micros)
        kind = str(row.entry_kind)
        if kind == "charge":
            direct_micros += amt
        elif kind == "shared_allocation":
            shared_micros += amt
        elif kind == "adjustment":
            adj_micros += amt
        line_items.append(
            {
                "entry_kind": kind,
                "feature": str(row.feature),
                "provider": str(row.provider),
                "model": str(row.model),
                "entry_count": int(row.entry_count),
                "amount_micros": amt,
            }
        )

    total_micros = direct_micros + shared_micros + adj_micros
    total_requests = int(usage_agg.reqs)
    total_tokens = int(usage_agg.tokens)

    canonical_payload: dict[str, object] = {
        "tenant_id": str(tenant_id),
        "tenant_slug": tenant_slug,
        "tenant_name": tenant_name,
        "period": period,
        "currency": "USD",
        "unit": "micro_usd",
        "direct_cost_micros": direct_micros,
        "shared_cost_micros": shared_micros,
        "adjustments_micros": adj_micros,
        "total_cost_micros": total_micros,
        "total_requests": total_requests,
        "total_tokens": total_tokens,
        "line_items": line_items,
    }
    canonical_bytes = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    statement_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    pdf_bytes = render_statement_pdf_bytes(
        tenant_slug=tenant_slug,
        tenant_name=tenant_name,
        tenant_id=tenant_id,
        period=period,
        direct_cost_micros=direct_micros,
        shared_cost_micros=shared_micros,
        adjustments_micros=adj_micros,
        total_cost_micros=total_micros,
        total_requests=total_requests,
        total_tokens=total_tokens,
        statement_sha256=statement_sha256,
        line_items=line_items,
    )
    pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()

    return StatementSnapshot(
        statement_json=canonical_payload,
        statement_sha256=statement_sha256,
        pdf_bytes=pdf_bytes,
        pdf_sha256=pdf_sha256,
        direct_cost_micros=direct_micros,
        shared_cost_micros=shared_micros,
        adjustments_micros=adj_micros,
        total_cost_micros=total_micros,
        total_requests=total_requests,
        total_tokens=total_tokens,
    )


async def run_monthly_close_for_tenant(
    session: AsyncSession,
    *,
    tenant_slug: str,
    tenant_name: str,
    period: str,
) -> MonthlyStatement:
    """Idempotently freeze a tenant's monthly statement and return its deterministic checksums."""
    tenant_id = require_tenant_id()
    snapshot = await build_statement_snapshot(
        session,
        tenant_slug=tenant_slug,
        tenant_name=tenant_name,
        period=period,
    )
    stmt = (
        pg_insert(MonthlyStatement)
        .values(
            id=uuid4(),
            tenant_id=tenant_id,
            period=period,
            status="closed",
            direct_cost_micros=snapshot.direct_cost_micros,
            shared_cost_micros=snapshot.shared_cost_micros,
            adjustments_micros=snapshot.adjustments_micros,
            total_cost_micros=snapshot.total_cost_micros,
            total_requests=snapshot.total_requests,
            total_tokens=snapshot.total_tokens,
            statement_json=snapshot.statement_json,
            statement_sha256=snapshot.statement_sha256,
            pdf_bytes=snapshot.pdf_bytes,
            pdf_sha256=snapshot.pdf_sha256,
            closed_at=datetime.now(UTC),
        )
        .on_conflict_do_nothing(index_elements=["tenant_id", "period"])
    )
    await session.execute(stmt)
    closed = (
        await session.execute(
            select(MonthlyStatement).where(
                MonthlyStatement.tenant_id == tenant_id,
                MonthlyStatement.period == period,
            )
        )
    ).scalar_one()
    return closed
