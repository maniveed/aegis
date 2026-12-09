"""SVG knee/comparison/soak charts plus JSON, HTML, and Markdown reporting for Phase 10."""

import html
import json
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from tools.loadtest.models import (
    ExplainSummary,
    HotspotFrame,
    LoadBenchmarkBundle,
    ScenarioMetrics,
    SoakSample,
    StressStepPoint,
)
from tools.loadtest.profiler import format_micros_usd


def detect_knee_rps(steps: Sequence[StressStepPoint], *, p95_budget_ms: float = 400.0) -> float:
    """Identify throughput knee where p95 crosses budget or 5xx/saturation errors begin."""
    if not steps:
        return 0.0
    healthy_rps = steps[0].achieved_rps or steps[0].target_rps
    for step in steps:
        total = max(1, step.ok_count + step.rate_limited_count + step.error_count)
        err_ratio = step.error_count / total
        if step.p95_ms <= p95_budget_ms and err_ratio < 0.02:
            healthy_rps = max(healthy_rps, step.achieved_rps or step.target_rps)
        else:
            break
    return round(healthy_rps, 1)


def _scenario_from_dict(raw: dict[str, Any]) -> ScenarioMetrics:
    return ScenarioMetrics(
        name=str(raw["name"]),
        duration_seconds=float(raw["duration_seconds"]),
        total_requests=int(raw["total_requests"]),
        achieved_rps=float(raw["achieved_rps"]),
        p50_ms=float(raw["p50_ms"]),
        p95_ms=float(raw["p95_ms"]),
        p99_ms=float(raw["p99_ms"]),
        error_rate=float(raw["error_rate"]),
        rate_limited_429_rate=float(raw["rate_limited_429_rate"]),
        passed_thresholds=bool(raw["passed_thresholds"]),
        extra=dict(raw.get("extra", {})),
    )


def load_bundle_json(path: Path) -> LoadBenchmarkBundle:
    """Load a persisted LoadBenchmarkBundle JSON artifact cleanly."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    exp = raw["explain_summary"]
    return LoadBenchmarkBundle(
        label=str(raw["label"]),
        generated_at_utc=str(raw["generated_at_utc"]),
        hardware_summary=str(raw["hardware_summary"]),
        worker_config=str(raw["worker_config"]),
        smoke=_scenario_from_dict(raw["smoke"]),
        baseline=_scenario_from_dict(raw["baseline"]),
        stress_steps=tuple(StressStepPoint(**item) for item in raw.get("stress_steps", [])),
        knee_rps=float(raw["knee_rps"]),
        spike=_scenario_from_dict(raw["spike"]),
        soak=_scenario_from_dict(raw["soak"]),
        soak_samples=tuple(SoakSample(**item) for item in raw.get("soak_samples", [])),
        noisy_neighbor_solo_p99_ms=float(raw["noisy_neighbor_solo_p99_ms"]),
        noisy_neighbor_flood_p99_ms=float(raw["noisy_neighbor_flood_p99_ms"]),
        noisy_neighbor_delta_pct=float(raw["noisy_neighbor_delta_pct"]),
        noisy_tenant_a_429_count=int(raw["noisy_tenant_a_429_count"]),
        guardrail_on_p95_ms=float(raw["guardrail_on_p95_ms"]),
        guardrail_off_p95_ms=float(raw["guardrail_off_p95_ms"]),
        guardrail_tax_ms=float(raw["guardrail_tax_ms"]),
        streaming_concurrent_vus=int(raw["streaming_concurrent_vus"]),
        streaming_ttft_p50_ms=float(raw["streaming_ttft_p50_ms"]),
        streaming_ttft_p95_ms=float(raw["streaming_ttft_p95_ms"]),
        streaming_completed_streams=int(raw["streaming_completed_streams"]),
        cost_total_requests=int(raw["cost_total_requests"]),
        cost_total_micros=int(raw["cost_total_micros"]),
        cost_per_1k_requests_micros=int(raw["cost_per_1k_requests_micros"]),
        explain_summary=ExplainSummary(**exp),
        top_hotspots=tuple(HotspotFrame(**item) for item in raw.get("top_hotspots", [])),
        pg_stat_top_queries=tuple(raw.get("pg_stat_top_queries", ())),
    )


def render_knee_svg(
    primary: LoadBenchmarkBundle,
    *,
    baseline_before: LoadBenchmarkBundle | None = None,
) -> str:
    """Render latency-vs-throughput SVG curve highlighting the measured throughput knee."""
    w, h = 760, 290
    pad_l, pad_r, pad_t, pad_b = 64, 32, 42, 46
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    all_steps = list(primary.stress_steps)
    if baseline_before:
        all_steps.extend(baseline_before.stress_steps)
    max_x = max([s.target_rps for s in all_steps] + [primary.knee_rps, 100.0]) * 1.08
    max_y = max([s.p95_ms for s in all_steps] + [450.0]) * 1.15

    def _xy(rps: float, ms: float) -> tuple[float, float]:
        x = pad_l + (rps / max_x) * plot_w
        y = pad_t + plot_h - (min(ms, max_y) / max_y) * plot_h
        return x, y

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" '
        'style="max-width:760px;background:#0f172a;border-radius:8px;'
        'font-family:ui-monospace,Consolas,monospace">',
        '<text x="16" y="25" fill="#f8fafc" font-size="13" font-weight="bold">'
        "Latency vs Throughput (p95 ms vs Target RPS) with Annotated Saturation Knee"
        "</text>",
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" '
        'stroke="#475569" stroke-width="1"/>',
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{pad_l + plot_w}" y2="{pad_t + plot_h}" '
        'stroke="#475569" stroke-width="1"/>',
    ]

    # 400ms SLO threshold line
    _, budget_y = _xy(0.0, 400.0)
    parts.append(
        f'<line x1="{pad_l}" y1="{budget_y:.1f}" x2="{pad_l + plot_w}" y2="{budget_y:.1f}" '
        'stroke="#f59e0b" stroke-width="1" stroke-dasharray="5,4"/>'
    )
    parts.append(
        f'<text x="{pad_l + 6}" y="{budget_y - 5:.1f}" fill="#f59e0b" font-size="10">'
        "400ms p95 budget</text>"
    )

    def _poly(steps: Sequence[StressStepPoint], color: str, dash: str = "") -> None:
        if not steps:
            return
        pts = " ".join(
            f"{_xy(s.target_rps, s.p95_ms)[0]:.1f},{_xy(s.target_rps, s.p95_ms)[1]:.1f}"
            for s in steps
        )
        d_attr = f' stroke-dasharray="{dash}"' if dash else ""
        parts.append(
            f'<polyline fill="none" stroke="{color}" stroke-width="2.5"{d_attr} points="{pts}"/>'
        )
        for s in steps:
            cx, cy = _xy(s.target_rps, s.p95_ms)
            parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="3.5" fill="{color}"/>')

    if baseline_before:
        _poly(baseline_before.stress_steps, "#ef4444", "4,3")
        parts.append(
            f'<text x="{w - 235}" y="25" fill="#ef4444" font-size="11">'
            f"Before ({baseline_before.knee_rps:.0f} RPS)</text>"
        )
    _poly(primary.stress_steps, "#22c55e")
    kx, _ky = _xy(primary.knee_rps, 220.0)
    parts.append(
        f'<line x1="{kx:.1f}" y1="{pad_t}" x2="{kx:.1f}" y2="{pad_t + plot_h}" '
        'stroke="#38bdf8" stroke-width="1.5" stroke-dasharray="3,3"/>'
    )
    parts.append(
        f'<text x="{min(w - 135, kx + 6):.1f}" y="{pad_t + 16}" fill="#38bdf8" font-size="11">'
        f"Knee: {primary.knee_rps:.0f} RPS</text>"
    )
    parts.append(
        f'<text x="{pad_l + plot_w / 2 - 40:.1f}" y="{h - 10}" fill="#94a3b8" font-size="11">'
        "Target RPS</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def render_before_after_svg(
    *,
    before: LoadBenchmarkBundle,
    after: LoadBenchmarkBundle,
) -> str:
    """Render before-vs-after p95 and throughput improvement comparison SVG bars."""
    rows: list[tuple[str, float, float, str]] = [
        ("Baseline p95", before.baseline.p95_ms, after.baseline.p95_ms, "ms"),
        ("Baseline p99", before.baseline.p99_ms, after.baseline.p99_ms, "ms"),
        ("Guards ON p95", before.guardrail_on_p95_ms, after.guardrail_on_p95_ms, "ms"),
        ("200 SSE TTFT p95", before.streaming_ttft_p95_ms, after.streaming_ttft_p95_ms, "ms"),
        ("Knee Throughput", before.knee_rps, after.knee_rps, "RPS"),
    ]
    w = 760
    row_h = 40
    left_pad = 155
    right_pad = 140
    bar_max = w - left_pad - right_pad
    h = 46 + len(rows) * row_h + 24

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" '
        'style="max-width:760px;background:#0f172a;border-radius:8px;'
        'font-family:ui-monospace,Consolas,monospace">',
        '<text x="16" y="24" fill="#f8fafc" font-size="13" font-weight="bold">'
        "Before vs After Optimization (Red = Before | Green = After)"
        "</text>",
    ]
    for idx, (label, b_val, a_val, unit) in enumerate(rows):
        y = 42 + idx * row_h
        peak = max(b_val, a_val, 1.0)
        bw = max(2.0, (b_val / peak) * bar_max)
        aw = max(2.0, (a_val / peak) * bar_max)
        parts.append(
            f'<text x="16" y="{y + 18}" fill="#cbd5e1" font-size="11">{html.escape(label)}</text>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y + 4}" width="{bw:.1f}" height="10" fill="#ef4444" rx="2"/>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y + 17}" width="{aw:.1f}" '
            'height="10" fill="#22c55e" rx="2"/>'
        )
        parts.append(
            f'<text x="{left_pad + bar_max + 8}" y="{y + 19}" fill="#e2e8f0" font-size="10">'
            f"{b_val:.1f} -> {a_val:.1f} {unit}</text>"
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_soak_svg(samples: Sequence[SoakSample]) -> str:
    """Render Soak API RSS memory and open PostgreSQL connections time-series SVG."""
    w, h = 760, 220
    pad_l, pad_r, pad_t, pad_b = 58, 56, 38, 36
    pw = w - pad_l - pad_r
    ph = h - pad_t - pad_b
    max_t = max([s.elapsed_seconds for s in samples] + [1.0])
    max_rss = max([s.total_rss_mb for s in samples] + [256.0]) * 1.2
    max_conn = max([float(s.pg_total_conns) for s in samples] + [10.0]) * 1.2

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" '
        'style="max-width:760px;background:#0f172a;border-radius:8px;'
        'font-family:ui-monospace,Consolas,monospace">',
        '<text x="16" y="23" fill="#f8fafc" font-size="13" font-weight="bold">'
        "Soak Stability: API RSS Memory (MB, blue) &amp; PG Connections (emerald)"
        "</text>",
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + ph}" stroke="#475569"/>',
        f'<line x1="{pad_l}" y1="{pad_t + ph}" x2="{pad_l + pw}" y2="{pad_t + ph}" '
        'stroke="#475569"/>',
    ]
    if samples:
        rss_pts = " ".join(
            f"{pad_l + (s.elapsed_seconds / max_t) * pw:.1f},"
            f"{pad_t + ph - (s.total_rss_mb / max_rss) * ph:.1f}"
            for s in samples
        )
        conn_pts = " ".join(
            f"{pad_l + (s.elapsed_seconds / max_t) * pw:.1f},"
            f"{pad_t + ph - (s.pg_total_conns / max_conn) * ph:.1f}"
            for s in samples
        )
        parts.append(
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2" points="{rss_pts}"/>'
        )
        parts.append(
            f'<polyline fill="none" stroke="#22c55e" stroke-width="2" points="{conn_pts}"/>'
        )
        parts.append(
            f'<text x="{w - 205}" y="23" fill="#94a3b8" font-size="10">'
            f"Peak RSS {max(s.total_rss_mb for s in samples):.1f}MB | "
            f"Peak PG {max(s.pg_total_conns for s in samples)}</text>"
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_markdown_report(
    after: LoadBenchmarkBundle,
    *,
    before: LoadBenchmarkBundle | None = None,
) -> str:
    """Render concise Markdown load & performance report answering all Section 5.5 gates."""
    lines: list[str] = [
        "# AEGIS Phase 10 - Load & Performance Engineering Report",
        "",
        f"- **Generated (UTC)**: `{after.generated_at_utc}`",
        f"- **Hardware**: `{after.hardware_summary}`",
        f"- **Active Runtime Config**: `{after.worker_config}`",
    ]
    if before is not None:
        p95_drop_pct = (
            ((before.baseline.p95_ms - after.baseline.p95_ms) / before.baseline.p95_ms) * 100.0
            if before.baseline.p95_ms > 0
            else 0.0
        )
        lines.append(
            f"- **Measured Optimisation Impact (Baseline p95)**: "
            f"`{before.baseline.p95_ms:.2f} ms` -> **`{after.baseline.p95_ms:.2f} ms`** "
            f"(`{p95_drop_pct:+.1f}%` change; Knee `{before.knee_rps:.0f}` -> "
            f"`{after.knee_rps:.0f} RPS`)"
        )

    lines.extend(
        [
            "",
            "## 1. Scenario Summary (After Tuning)",
            "",
            (
                "| Scenario | Requests | Achieved RPS | p50 (ms) | p95 (ms) | "
                "p99 (ms) | Error % | 429 % |"
            ),
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for sc in (after.smoke, after.baseline, after.spike, after.soak):
        lines.append(
            f"| `{sc.name}` | {sc.total_requests} | {sc.achieved_rps:.1f} | "
            f"{sc.p50_ms:.2f} | {sc.p95_ms:.2f} | {sc.p99_ms:.2f} | "
            f"{sc.error_rate * 100:.2f}% | {sc.rate_limited_429_rate * 100:.2f}% |"
        )

    lines.extend(
        [
            "",
            "## 2. Throughput Ramp & Saturation Knee",
            "",
            (
                f"- **Measured Knee**: `{after.knee_rps:.1f} RPS` "
                "(highest step within `p95 <= 400 ms` & `< 2%` errors)"
            ),
            "",
            (
                "| Target RPS | Achieved RPS | p50 (ms) | p95 (ms) | "
                "p99 (ms) | 200 OK | 429 RL | Errors |"
            ),
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for pt in after.stress_steps:
        lines.append(
            f"| {pt.target_rps:.0f} | {pt.achieved_rps:.1f} | {pt.p50_ms:.2f} | "
            f"{pt.p95_ms:.2f} | {pt.p99_ms:.2f} | {pt.ok_count} | "
            f"{pt.rate_limited_count} | {pt.error_count} |"
        )

    if before is not None:
        lines.extend(
            [
                "",
                "## 3. Before vs After Bottleneck Optimization",
                "",
                (
                    "| Metric | Before (`1 worker`, split SQL + savepoint) | "
                    "After (tuned stack) | Delta |"
                ),
                "| --- | --- | --- | --- |",
                (
                    f"| Baseline p50 (ms) | {before.baseline.p50_ms:.2f} | "
                    f"**{after.baseline.p50_ms:.2f}** | "
                    f"{after.baseline.p50_ms - before.baseline.p50_ms:+.2f} ms |"
                ),
                (
                    f"| Baseline p95 (ms) | {before.baseline.p95_ms:.2f} | "
                    f"**{after.baseline.p95_ms:.2f}** | "
                    f"{after.baseline.p95_ms - before.baseline.p95_ms:+.2f} ms |"
                ),
                (
                    f"| Baseline p99 (ms) | {before.baseline.p99_ms:.2f} | "
                    f"**{after.baseline.p99_ms:.2f}** | "
                    f"{after.baseline.p99_ms - before.baseline.p99_ms:+.2f} ms |"
                ),
                (
                    f"| Saturation Knee (RPS) | {before.knee_rps:.1f} | "
                    f"**{after.knee_rps:.1f}** | "
                    f"{after.knee_rps - before.knee_rps:+.1f} RPS |"
                ),
                (
                    f"| Retrieval SQL round-trips / query | "
                    f"{before.explain_summary.sql_round_trips} | "
                    f"**{after.explain_summary.sql_round_trips}** | "
                    f"{after.explain_summary.sql_round_trips - before.explain_summary.sql_round_trips:+d}"  # noqa: E501
                    " |"
                ),
                (
                    f"| 200 SSE Streams TTFT p95 (ms) | {before.streaming_ttft_p95_ms:.2f} | "
                    f"**{after.streaming_ttft_p95_ms:.2f}** | "
                    f"{after.streaming_ttft_p95_ms - before.streaming_ttft_p95_ms:+.2f} ms |"
                ),
            ]
        )

    rss_start = after.soak_samples[0].total_rss_mb if after.soak_samples else 0.0
    rss_end = after.soak_samples[-1].total_rss_mb if after.soak_samples else 0.0
    conn_peak = max((s.pg_total_conns for s in after.soak_samples), default=0)
    lines.extend(
        [
            "",
            "## 4. Isolation, Guardrail Tax, Soak & Ledger Cost",
            "",
            (
                f"- **Noisy-Neighbor 10x Flood**: Tenant B `p99` moved from "
                f"`{after.noisy_neighbor_solo_p99_ms:.2f} ms` to "
                f"`{after.noisy_neighbor_flood_p99_ms:.2f} ms` "
                f"(`{after.noisy_neighbor_delta_pct:+.2f}%`; Tenant A throttled with "
                f"`{after.noisy_tenant_a_429_count}` HTTP `429` responses)"
            ),
            (
                f"- **Guardrail Latency Tax (L0-L6 ON vs OFF)**: "
                f"`{after.guardrail_on_p95_ms:.2f} ms` vs `{after.guardrail_off_p95_ms:.2f} ms` "
                f"(`{after.guardrail_tax_ms:+.2f} ms` at `p95`)"
            ),
            (
                f"- **Streaming Concurrency (`{after.streaming_concurrent_vus}` SSE streams)**: "
                f"`{after.streaming_completed_streams}` completed cleanly; "
                f"`TTFT p50 = {after.streaming_ttft_p50_ms:.2f} ms`, "
                f"`TTFT p95 = {after.streaming_ttft_p95_ms:.2f} ms`"
            ),
            (
                f"- **Soak Stability**: RSS `{rss_start:.1f} MB -> {rss_end:.1f} MB` "
                f"({len(after.soak_samples)} samples), peak Postgres connections `{conn_peak}`"
            ),
            (
                f"- **Real Ledger Cost per 1,000 Requests**: `{after.cost_total_requests}` rated "
                f"chat events totaling `{after.cost_total_micros}` micro-USD "
                f"(`{format_micros_usd(after.cost_total_micros)}`) -> "
                f"**`{after.cost_per_1k_requests_micros}` micro-USD / 1k requests** "
                f"(`{format_micros_usd(after.cost_per_1k_requests_micros)} / 1k`)"
            ),
            "",
            "## 5. Profiling & EXPLAIN (ANALYZE, BUFFERS)",
            "",
            (
                f"- **Hybrid Retrieval Plan**: "
                f"`exec = {after.explain_summary.execution_ms:.3f} ms`, "
                f"`planning = {after.explain_summary.planning_ms:.3f} ms`, "
                f"`shared_hit = {after.explain_summary.shared_hit_blocks}`, "
                f"`shared_read = {after.explain_summary.shared_read_blocks}`, "
                f"`sql_round_trips = {after.explain_summary.sql_round_trips}`"
            ),
            "",
            "### Top CPU Hotspots (`cProfile`)",
            "",
            "| Function | Calls | Self (ms) | Cumulative (ms) | % Total |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for hf in after.top_hotspots[:8]:
        lines.append(
            f"| `{hf.function}` | {hf.ncalls} | {hf.tottime_ms:.2f} | "
            f"{hf.cumtime_ms:.2f} | {hf.pct_of_total:.1f}% |"
        )

    lines.extend(
        [
            "",
            "## 6. What We Would Do Next",
            "",
            (
                "- Offload spaCy NER / Presidio tokenization or move to ONNX INT8 NER "
                "to trim per-worker CPU time further."
            ),
            (
                "- Add an external connection multiplexer (PgBouncer transaction pooling) "
                "when scaling horizontally past 10 ECS tasks."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def render_html_report(
    after: LoadBenchmarkBundle,
    *,
    before: LoadBenchmarkBundle | None = None,
) -> str:
    """Render standalone HTML report containing embedded SVG knee, comparison, & soak charts."""
    knee_svg = render_knee_svg(after, baseline_before=before)
    soak_svg = render_soak_svg(after.soak_samples)
    cmp_svg = (
        render_before_after_svg(before=before, after=after)
        if before is not None
        else "<p>Single-run capture (run compare for before/after bars).</p>"
    )
    p95_txt = f"{after.baseline.p95_ms:.1f} ms"
    if before is not None:
        p95_txt = f"{before.baseline.p95_ms:.1f} -> {after.baseline.p95_ms:.1f} ms"

    cost_1k_str = format_micros_usd(after.cost_per_1k_requests_micros)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AEGIS Phase 10 Load &amp; Performance Report</title>
<style>
  body {{
    font-family: system-ui, -apple-system, sans-serif;
    margin: 2rem auto;
    max-width: 960px;
    color: #0f172a;
    line-height: 1.5;
  }}
  .cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 1rem;
    margin: 1.25rem 0;
  }}
  .card {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem; }}
  .val {{ font-size: 1.25rem; font-weight: 700; margin-top: 0.25rem; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 1rem; border-radius: 8px; overflow: auto; }}
</style>
</head>
<body>
<h1>AEGIS Phase 10 - Load &amp; Performance Report</h1>
<p>Generated UTC: <code>{html.escape(after.generated_at_utc)}</code> | Hardware:
  <code>{html.escape(after.hardware_summary)}</code></p>
<div class="cards">
  <div class="card"><div>Baseline p95</div><div class="val">{html.escape(p95_txt)}</div></div>
  <div class="card"><div>Throughput Knee</div><div class="val">{after.knee_rps:.0f} RPS</div></div>
  <div class="card">
    <div>Noisy-Neighbor Shift</div>
    <div class="val">{after.noisy_neighbor_delta_pct:+.1f}%</div>
  </div>
  <div class="card">
    <div>Cost / 1k Requests</div>
    <div class="val">{html.escape(cost_1k_str)}</div>
  </div>
</div>
<h2>Latency vs Throughput &amp; Saturation Knee</h2>
{knee_svg}
<h2>Before vs After Optimization</h2>
{cmp_svg}
<h2>Soak Memory RSS &amp; PostgreSQL Connections</h2>
{soak_svg}
<h2>Hybrid Retrieval EXPLAIN (ANALYZE, BUFFERS)</h2>
<pre>{html.escape(after.explain_summary.plan_text)}</pre>
</body>
</html>
"""


def write_load_report_bundle(
    after: LoadBenchmarkBundle,
    *,
    before: LoadBenchmarkBundle | None = None,
    out_dir: Path,
) -> None:
    """Persist report.json, report.html, REPORT.md, and raw stage snapshots into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {"after": asdict(after)}
    if before is not None:
        payload["before"] = asdict(before)
    (out_dir / "report.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (out_dir / f"{after.label}.json").write_text(
        json.dumps(asdict(after), indent=2) + "\n",
        encoding="utf-8",
    )
    (out_dir / "REPORT.md").write_text(
        render_markdown_report(after, before=before),
        encoding="utf-8",
    )
    (out_dir / "report.html").write_text(
        render_html_report(after, before=before),
        encoding="utf-8",
    )
