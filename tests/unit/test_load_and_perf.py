"""Unit tests for Phase 10 k6 load scripts, Grafana dashboard, SVG charts, & cost math."""

import ast
import json
from pathlib import Path

from fastapi.testclient import TestClient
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
from tools.loadtest.runner import _parse_standard_scenario, _parse_stress_steps

from aegis.core.config import Settings
from aegis.core.redaction import scrub_sensitive_text
from aegis.main import create_app
from aegis.privacy.recognizers import FastSpacyNlpEngine, build_presidio_analyzer
from aegis.privacy.service import PiiEngine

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


def test_k6_flat_v055_summary_parsing() -> None:
    """Runner parses flat k6 v0.55.0 --summary-export metrics (with 'value' rates)."""
    baseline_summary = {
        "metrics": {
            "http_reqs": {"count": 274, "rate": 10.84},
            "baseline_chat_ms": {"med": 4552.98, "p(95)": 7476.85, "p(99)": 8669.32},
            "baseline_error_rate": {"passes": 54, "fails": 220, "value": 0.19708},
            "spike_429_rate": {"passes": 124, "fails": 100, "value": 0.55856},
        }
    }
    parsed = _parse_standard_scenario(
        name="baseline",
        summary=baseline_summary,
        duration_seconds=20.0,
        passed_thresholds=False,
        latency_metric="baseline_chat_ms",
        err_metric="baseline_error_rate",
        rl_metric="spike_429_rate",
    )
    assert parsed.total_requests == 274
    assert parsed.achieved_rps == 10.84
    assert parsed.p50_ms == 4552.98
    assert parsed.p95_ms == 7476.85
    assert parsed.p99_ms == 8669.32
    assert parsed.error_rate == 0.19708
    assert parsed.rate_limited_429_rate == 0.55856

    stress_summary = {
        "metrics": {
            "step_lat_0": {"med": 85.52, "p(95)": 131.8, "p(99)": 233.01},
            "step_ok_0": {"count": 80, "rate": 8.0},
            "step_rl_0": {"count": 0, "rate": 0.0},
            "step_err_0": {"count": 0, "rate": 0.0},
            "step_lat_1": {"med": 140.2, "p(95)": 245.5, "p(99)": 380.1},
            "step_ok_1": {"count": 150, "rate": 15.0},
            "step_rl_1": {"count": 5, "rate": 0.5},
            "step_err_1": {"count": 0, "rate": 0.0},
        }
    }
    steps = _parse_stress_steps(summary=stress_summary, steps=[8.0, 16.0], step_seconds=10.0)
    assert len(steps) == 2
    assert steps[0].achieved_rps == 8.0
    assert steps[0].p95_ms == 131.8
    assert steps[1].ok_count == 150
    assert steps[1].rate_limited_count == 5


def test_fast_spacy_clean_cache_and_non_sse_gzip() -> None:
    """Verify pruned spaCy pipeline, zero-plaintext clean cache, and SSE GZip exclusion."""
    analyzer = build_presidio_analyzer(spacy_model="en_core_web_sm")
    assert isinstance(analyzer.nlp_engine, FastSpacyNlpEngine)
    pipes = analyzer.nlp_engine.get_nlp("en").pipe_names
    assert "ner" in pipes
    assert "parser" not in pipes
    assert "lemmatizer" not in pipes

    engine = PiiEngine(analyzer=analyzer)
    clean_text = "Oncology protocol overview without sensitive identifiers."
    canon1, dets1 = engine.detect_sync(clean_text)
    assert canon1 == clean_text
    assert dets1 == []
    assert len(engine._clean_digest_cache) == 1
    assert all(isinstance(k, bytes) and len(k) == 32 for k in engine._clean_digest_cache)

    # Custom tenant deny list invalidates cleanly without stale hit.
    _, dets_denied = engine.detect_sync(clean_text, tenant_deny_list=("Oncology",))
    assert any(d.entity_type == "TENANT_SECRET" for d in dets_denied)

    # Batch path scans multiple chunks while catching embedded person names.
    batch = engine._detect_many_sync(
        [clean_text, "Dr. Priya Nair reviewed the oncology summary."],
        tenant_deny_list=(),
    )
    assert batch[0][1] == []
    assert any(d.entity_type == "PERSON" for d in batch[1][1])

    # Non-SSE routes gzip payloads above minimum size; SSE keeps Content-Encoding unbuffered.
    from starlette.responses import StreamingResponse

    app = create_app(Settings(env="ci", gzip_enabled=True, gzip_minimum_size=128))

    @app.get("/_test/large-json")
    async def _large_json() -> dict[str, str]:
        return {"data": "a" * 512}

    @app.get("/_test/sse")
    async def _sse() -> StreamingResponse:
        async def _gen() -> object:
            yield "event: token\ndata: " + ("x" * 512) + "\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream")  # type: ignore[arg-type]

    client = TestClient(app)
    r_json = client.get("/_test/large-json", headers={"Accept-Encoding": "gzip"})
    assert r_json.status_code == 200
    assert r_json.headers.get("content-encoding") == "gzip"

    r_sse = client.get("/_test/sse", headers={"Accept-Encoding": "gzip"})
    assert r_sse.status_code == 200
    assert "content-encoding" not in r_sse.headers

    # Random UUIDs whose trailing 12 chars are all digits must never be Aadhaar-redacted.
    assert scrub_sensitive_text("tenant 146aeb4a-4e5f-4cd2-bc1a-612732270457") == (
        "tenant 146aeb4a-4e5f-4cd2-bc1a-612732270457"
    )
    assert scrub_sensitive_text("aadhaar 2345 6789 0123") == "aadhaar [REDACTED:AADHAAR]"
    assert scrub_sensitive_text("call +91 9876543210") == "call [REDACTED:PHONE]"
