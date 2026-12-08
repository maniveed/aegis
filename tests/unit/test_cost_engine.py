"""Unit and Hypothesis property tests enforcing integer micro-USD cost invariants."""

import ast
import io
import json
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pypdf import PdfReader

from aegis.cost.allocator import (
    PoolWeights,
    TenantUsageMetrics,
    allocate_pool_largest_remainder,
    compute_composite_weight,
)
from aegis.cost.anomaly import evaluate_hourly_spend_ewma
from aegis.cost.rating import PriceRate, compute_token_cost_micros
from aegis.cost.reconcile import compare_ledger_vs_provider
from aegis.cost.statements import micros_to_usd_str, render_statement_pdf_bytes

_COST_DIR = Path("apps/api/aegis/cost")
_GRAFANA_DASHBOARD = Path("ops/grafana/dashboards/cost-per-tenant.json")


def test_cost_package_uses_zero_floats_and_zero_true_division() -> None:
    """Enforce AGENTS.md Rule 6 via AST: zero floats or '/' division in aegis/cost."""
    cost_files = sorted(_COST_DIR.glob("*.py"))
    assert cost_files, "Expected modules inside apps/api/aegis/cost/"
    for path in cost_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                raise AssertionError(
                    f"Forbidden floating-point division '/' in {path}:{node.lineno}"
                )
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                raise AssertionError(
                    f"Forbidden float literal {node.value!r} in {path}:{node.lineno}"
                )
            if isinstance(node, ast.Name) and node.id == "float":
                raise AssertionError(f"Forbidden 'float' identifier in {path}:{node.lineno}")


@given(
    tokens_in=st.integers(min_value=0, max_value=50_000_000),
    tokens_out=st.integers(min_value=0, max_value=50_000_000),
    tokens_cached=st.integers(min_value=0, max_value=50_000_000),
    in_price=st.integers(min_value=0, max_value=25_000_000),
    out_price=st.integers(min_value=0, max_value=50_000_000),
    cached_price=st.integers(min_value=0, max_value=10_000_000),
)
def test_compute_token_cost_micros_exact_ceiling_and_integer_type(
    tokens_in: int,
    tokens_out: int,
    tokens_cached: int,
    in_price: int,
    out_price: int,
    cached_price: int,
) -> None:
    """Token rating always yields an exact non-negative integer ceiling micro-USD value."""
    rate = PriceRate(
        price_book_id=UUID("10000000-0000-0000-0000-000000000001"),
        in_micros_per_1m=in_price,
        out_micros_per_1m=out_price,
        cached_micros_per_1m=cached_price,
    )
    result = compute_token_cost_micros(
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        tokens_cached=tokens_cached,
        rate=rate,
    )
    assert type(result) is int
    numerator = tokens_in * in_price + tokens_out * out_price + tokens_cached * cached_price
    if numerator == 0:
        assert result == 0
    else:
        assert (result - 1) * 1_000_000 < numerator <= result * 1_000_000


@given(
    pool_micros=st.integers(min_value=0, max_value=10_000_000_000),
    weights=st.lists(
        st.integers(min_value=1, max_value=1_000_000),
        min_size=1,
        max_size=12,
    ),
)
def test_largest_remainder_exact_sum_and_order_invariance(
    pool_micros: int,
    weights: list[int],
) -> None:
    """Allocated shares sum identically to pool_micros regardless of dict insertion order."""
    tenant_ids = [UUID(int=i + 1) for i in range(len(weights))]
    forward = dict(zip(tenant_ids, weights, strict=True))
    reversed_map = dict(zip(reversed(tenant_ids), reversed(weights), strict=True))

    shares_fwd = allocate_pool_largest_remainder(pool_micros=pool_micros, tenant_weights=forward)
    shares_rev = allocate_pool_largest_remainder(
        pool_micros=pool_micros,
        tenant_weights=reversed_map,
    )

    assert shares_fwd == shares_rev
    assert sum(shares_fwd.values()) == pool_micros
    assert all(type(val) is int and val >= 0 for val in shares_fwd.values())


def test_composite_weight_and_ewma_anomaly_and_reconciliation() -> None:
    """Verify composite weights, EWMA z > 3 anomaly trigger, and >1% variance threshold."""
    tid = uuid4()
    weight = compute_composite_weight(
        TenantUsageMetrics(
            tenant_id=tid,
            requests=10,
            cpu_ms=500,
            stored_bytes=1_048_577,  # rounds up cleanly to 2 MiB
            tokens=2_000,
        ),
        PoolWeights(requests=1, cpu_ms=1, stored_mib=10, tokens=1),
    )
    assert weight == 10 + 500 + 20 + 2_000

    steady = evaluate_hourly_spend_ewma(
        tenant_id=tid,
        baseline_hours_micros=[10_000] * 24,
        current_hour_micros=10_800,
    )
    assert not steady.exceeds_z3

    spike = evaluate_hourly_spend_ewma(
        tenant_id=tid,
        baseline_hours_micros=[10_000] * 24,
        current_hour_micros=25_000,
    )
    assert spike.exceeds_z3
    assert spike.z_milli > 3_000

    within_1pct = compare_ledger_vs_provider(
        provider="mock",
        period="2026-12",
        ledger_micros=10_100,
        provider_micros=10_000,
    )
    assert not within_1pct.alert_triggered
    assert within_1pct.variance_bps == 100

    over_1pct = compare_ledger_vs_provider(
        provider="mock",
        period="2026-12",
        ledger_micros=10_101,
        provider_micros=10_000,
    )
    assert over_1pct.alert_triggered
    assert over_1pct.variance_bps == 101


def test_deterministic_pdf_statement_and_grafana_dashboard_valid() -> None:
    """Verify PDF rendering determinism via pypdf and valid Grafana FinOps dashboard JSON."""
    assert micros_to_usd_str(1_234_567) == "$1.234567"
    assert micros_to_usd_str(-42) == "-$0.000042"

    tid = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    kwargs: dict[str, object] = {
        "tenant_slug": "orbit",
        "tenant_name": "Orbit Health",
        "tenant_id": tid,
        "period": "2026-11",
        "direct_cost_micros": 1_500_000,
        "shared_cost_micros": 250_000,
        "adjustments_micros": -50_000,
        "total_cost_micros": 1_700_000,
        "total_requests": 420,
        "total_tokens": 980_000,
        "statement_sha256": "a" * 64,
        "line_items": [
            {
                "entry_kind": "charge",
                "feature": "chat",
                "provider": "mock",
                "model": "mock-fast",
                "amount_micros": 1_500_000,
            }
        ],
    }
    pdf_a = render_statement_pdf_bytes(**kwargs)  # type: ignore[arg-type]
    pdf_b = render_statement_pdf_bytes(**kwargs)  # type: ignore[arg-type]
    assert pdf_a == pdf_b

    reader = PdfReader(io.BytesIO(pdf_a))
    extracted = reader.pages[0].extract_text()
    assert "Orbit Health (orbit)" in extracted
    assert "$1.700000" in extracted
    assert "1700000 micros" in extracted

    raw_dash = json.loads(_GRAFANA_DASHBOARD.read_text(encoding="utf-8"))
    assert raw_dash["uid"] == "aegis-cost-per-tenant"
    assert len(raw_dash["panels"]) >= 4
    joined_sql = " ".join(
        tgt["rawSql"] for panel in raw_dash["panels"] for tgt in panel.get("targets", [])
    )
    assert "platform.cost_daily_aggregates" in joined_sql
    assert "platform.v_tenant_monthly_costs" in joined_sql
    assert "platform.cost_alerts" in joined_sql
    with pytest.raises(ValueError):
        compute_token_cost_micros(
            tokens_in=-1,
            tokens_out=0,
            tokens_cached=0,
            rate=PriceRate(tid, 1, 1, 1),
        )
