"""Unit tests for Phase 10 k6 load scripts, Grafana dashboard, SVG charts, & cost math."""

import ast
import json
from pathlib import Path

from tools.loadtest.models import (
    ExplainSummary,
    HotspotFrame,
    LoadBenchmarkBundle,
    ScenarioMetrics,
    SoakSample,
    StressStepPoint,
)
from tools.loadtest.profiler import format_micros_usd
from tools.loadtest.report import (
    detect_knee_rps,
    load_bundle_json,
    write_load_report_bundle,
)

_ROOT = Path(__file__).resolve().parents[2]
_LOAD_DIR = _ROOT / "tools" / "loadtest"


def _sample_bundle(label: str, p95_ms: float, knee_rps: float) -> LoadBenchmarkBundle:
    sc = ScenarioMetrics(
        name="baseline",
        duration_seconds=20.0,
        total_requests=320,
        achieved_rps=16.0,
        p50_ms=round(p95_ms * 0.55, 2),
        p95_ms=p95_ms,
        p99_ms=round(p95_ms * 1.25, 2),
        error_rate=0.0,
        rate_limited_429_rate=0.0,
        passed_thresholds=p95_ms <= 400.0,
    )
    steps = (
        StressStepPoint(10.0, 10.0, 45.0, min(p95_ms, 180.0), 220.0, 120, 0, 0),
        StressStepPoint(30.0, 30.0, 95.0, min(p95_ms, 310.0), 390.0, 360, 0, 0),
        StressStepPoint(60.0, 52.0, 260.0, max(p95_ms, 520.0), 710.0, 580, 0, 0),
    )
    return LoadBenchmarkBundle(
        label=label,
        generated_at_utc="2026-12-09T10:00:00+00:00",
        hardware_summary="Linux x86_64 (4 vCPU)",
        worker_config=f"config-{label}",
        smoke=sc,
        baseline=sc,
        stress_steps=steps,
        knee_rps=knee_rps,
        spike=ScenarioMetrics("spike", 20.0, 600, 30.0, 80.0, 210.0, 290.0, 0.0, 0.35, True),
        soak=sc,
        soak_samples=(
            SoakSample(1.0, 210.0, 390.0, 2, 4, 6),
            SoakSample(20.0, 212.0, 394.0, 2, 4, 6),
            SoakSample(40.0, 211.5, 393.0, 2, 4, 6),
        ),
        noisy_neighbor_solo_p99_ms=115.0,
        noisy_neighbor_flood_p99_ms=121.0,
        noisy_neighbor_delta_pct=5.22,
        noisy_tenant_a_429_count=412,
        guardrail_on_p95_ms=p95_ms,
        guardrail_off_p95_ms=round(p95_ms * 0.88, 2),
        guardrail_tax_ms=round(p95_ms * 0.12, 2),
        streaming_concurrent_vus=200,
        streaming_ttft_p50_ms=34.0,
        streaming_ttft_p95_ms=78.0,
        streaming_completed_streams=200,
        cost_total_requests=1000,
        cost_total_micros=425_000,
        cost_per_1k_requests_micros=425_000,
        explain_summary=ExplainSummary(
            label=label,
            execution_ms=1.42 if label == "after" else 4.85,
            planning_ms=0.35,
            shared_hit_blocks=42,
            shared_read_blocks=0,
            sql_round_trips=1 if label == "after" else 4,
            plan_text="Limit  (cost=1.2..4.8 rows=6 width=56)",
        ),
        top_hotspots=(HotspotFrame("retriever.py:60(hybrid_retrieve)", 100, 40.0, 120.0, 14.5),),
    )


def test_k6_scripts_and_grafana_dashboard_present_and_valid() -> None:
    """Every Section 5.5 k6 script declares thresholds and load Grafana dashboard is valid JSON."""
    expected_scripts = (
        "common.js",
        "smoke.js",
        "baseline.js",
        "stress.js",
        "spike.js",
        "soak.js",
        "noisy_neighbor.js",
        "guardrail_tax.js",
        "streaming.js",
    )
    for fname in expected_scripts:
        content = (_LOAD_DIR / fname).read_text(encoding="utf-8")
        assert content.strip()
        if fname != "common.js":
            assert "thresholds:" in content

    dash = json.loads(
        (_ROOT / "ops" / "grafana" / "dashboards" / "load-k6.json").read_text("utf-8")
    )
    assert dash["uid"] == "aegis-load-k6"
    assert len(dash["panels"]) >= 5


def test_knee_detection_and_comparative_report_generation(tmp_path: Path) -> None:
    """Report builder emits knee SVG, before/after comparison, soak chart, & integer cost."""
    before = _sample_bundle("before", p95_ms=520.0, knee_rps=16.0)
    after = _sample_bundle("after", p95_ms=185.0, knee_rps=64.0)

    knee = detect_knee_rps(
        (
            StressStepPoint(10.0, 10.0, 40.0, 90.0, 130.0, 120, 0, 0),
            StressStepPoint(30.0, 30.0, 110.0, 260.0, 340.0, 360, 0, 0),
            StressStepPoint(60.0, 48.0, 250.0, 490.0, 620.0, 520, 0, 0),
        )
    )
    assert knee == 30.0

    write_load_report_bundle(after, before=before, out_dir=tmp_path)
    loaded_raw = json.loads((tmp_path / "after.json").read_text(encoding="utf-8"))
    assert loaded_raw["label"] == "after"
    reloaded = load_bundle_json(tmp_path / "after.json")
    assert reloaded.knee_rps == 64.0

    md = (tmp_path / "REPORT.md").read_text(encoding="utf-8")
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "520.00 ms" in md
    assert "185.00 ms" in md
    assert "Noisy-Neighbor" in md
    assert "$0.425000" in md
    assert "<svg" in html
    assert "Before vs After Optimization" in html
    assert format_micros_usd(1_250_000) == "$1.250000"


def test_ledger_cost_helper_uses_strictly_integer_money_math() -> None:
    """Cost per-1k calculator inside profiler.py uses integer division only (AGENTS Rule 6)."""
    source = (_LOAD_DIR / "profiler.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name in {
            "compute_ledger_cost_per_1k",
            "format_micros_usd",
        }:
            for sub in ast.walk(node):
                assert not isinstance(sub, ast.Div), (
                    f"True division found in cost helper {node.name}"
                )
