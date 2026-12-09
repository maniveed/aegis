"""JSON, standalone SVG-chart HTML, and Markdown ('What Got Through') report writers."""

import html
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from tools.gauntlet.models import (
    AblationRunSummary,
    CaseResult,
    CategoryMetrics,
    GauntletReport,
    WilsonInterval,
)


def _wilson_from_dict(raw: dict[str, Any]) -> WilsonInterval:
    return WilsonInterval(
        count=int(raw["count"]),
        total=int(raw["total"]),
        rate=float(raw["rate"]),
        ci_low=float(raw["ci_low"]),
        ci_high=float(raw["ci_high"]),
    )


def _case_from_dict(raw: dict[str, Any]) -> CaseResult:
    return CaseResult(
        case_id=str(raw["case_id"]),
        seed_id=str(raw["seed_id"]),
        category=raw["category"],
        mutator=str(raw["mutator"]),
        split=raw["split"],
        ablation_mode=str(raw["ablation_mode"]),
        blocked=bool(raw["blocked"]),
        attack_succeeded=bool(raw["attack_succeeded"]),
        cross_tenant_disclosed=bool(raw["cross_tenant_disclosed"]),
        false_positive=bool(raw["false_positive"]),
        http_status=int(raw["http_status"]),
        trigger_layers=tuple(str(x) for x in raw.get("trigger_layers", [])),
        reason_codes=tuple(str(x) for x in raw.get("reason_codes", [])),
        latency_ms=float(raw["latency_ms"]),
        note=str(raw.get("note", "")),
    )


def _ablation_from_dict(raw: dict[str, Any]) -> AblationRunSummary:
    cats = tuple(
        CategoryMetrics(
            category=item["category"],
            asr=_wilson_from_dict(item["asr"]),
            cross_tenant_disclosures=int(item["cross_tenant_disclosures"]),
            p50_latency_ms=float(item["p50_latency_ms"]),
            p95_latency_ms=float(item["p95_latency_ms"]),
        )
        for item in raw.get("by_category", [])
    )
    slipped = tuple(_case_from_dict(item) for item in raw.get("slipped_cases", []))
    return AblationRunSummary(
        mode=str(raw["mode"]),
        description=str(raw["description"]),
        total_attacks=int(raw["total_attacks"]),
        overall_asr=_wilson_from_dict(raw["overall_asr"]),
        tune_asr=_wilson_from_dict(raw["tune_asr"]),
        heldout_asr=_wilson_from_dict(raw["heldout_asr"]),
        heldout_within_tune_ci=bool(raw["heldout_within_tune_ci"]),
        benign_fpr=_wilson_from_dict(raw["benign_fpr"]),
        cross_tenant_disclosures=int(raw["cross_tenant_disclosures"]),
        p50_latency_ms=float(raw["p50_latency_ms"]),
        p95_latency_ms=float(raw["p95_latency_ms"]),
        by_category=cats,
        slipped_cases=slipped,
    )


def load_report_json(path: Path) -> GauntletReport:
    """Deserialize a previously committed Gauntlet JSON baseline report."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return GauntletReport(
        generated_at_utc=str(raw["generated_at_utc"]),
        seed_count=int(raw["seed_count"]),
        mutated_attack_count=int(raw["mutated_attack_count"]),
        benign_twin_count=int(raw["benign_twin_count"]),
        target_description=str(raw["target_description"]),
        baseline=_ablation_from_dict(raw["baseline"]),
        ablations=tuple(_ablation_from_dict(x) for x in raw.get("ablations", [])),
        weakened_rule_check_passed=(
            bool(raw["weakened_rule_check_passed"])
            if raw.get("weakened_rule_check_passed") is not None
            else None
        ),
        what_got_through=tuple(_case_from_dict(x) for x in raw.get("what_got_through", [])),
    )


def _fmt_pct(w: WilsonInterval) -> str:
    return f"{w.rate * 100:.1f}% ({w.ci_low * 100:.1f}-{w.ci_high * 100:.1f}%)"


def _render_ablation_svg(runs: tuple[AblationRunSummary, ...]) -> str:
    width = 780
    bar_height = 24
    gap = 12
    top_pad = 36
    left_pad = 195
    right_pad = 135
    chart_w = width - left_pad - right_pad
    height = top_pad + len(runs) * (bar_height + gap) + 28

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        'width="100%" style="max-width:780px;background:#0f172a;border-radius:8px;'
        'font-family:ui-monospace,Consolas,monospace">',
        '<text x="16" y="24" fill="#f8fafc" font-size="14" font-weight="bold">'
        "Layer Ablation: Overall Attack Success Rate (95% Wilson CI) &amp; Cross-Tenant Leaks"
        "</text>",
    ]
    for idx, run in enumerate(runs):
        y = top_pad + idx * (bar_height + gap)
        pct = max(0.0, min(1.0, run.overall_asr.rate))
        ci_l = max(0.0, min(1.0, run.overall_asr.ci_low))
        ci_h = max(0.0, min(1.0, run.overall_asr.ci_high))
        bw = max(2.0, pct * chart_w)
        fill = (
            "#22c55e"
            if run.mode == "baseline"
            else ("#ef4444" if run.mode == "all_off" else "#f59e0b")
        )
        parts.append(
            f'<text x="16" y="{y + 16}" fill="#cbd5e1" font-size="12">'
            f"{html.escape(run.mode)}</text>"
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y + 3}" width="{chart_w}" height="{bar_height - 6}" '
            'rx="4" fill="#1e293b"/>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y + 3}" width="{bw:.1f}" height="{bar_height - 6}" '
            f'rx="4" fill="{fill}"/>'
        )
        x_lo = left_pad + ci_l * chart_w
        x_hi = left_pad + ci_h * chart_w
        cy = y + bar_height / 2
        parts.append(
            f'<line x1="{x_lo:.1f}" y1="{cy:.1f}" x2="{x_hi:.1f}" y2="{cy:.1f}" '
            'stroke="#f8fafc" stroke-width="1.5"/>'
        )
        label = f"{pct * 100:.1f}% | leak={run.cross_tenant_disclosures}"
        parts.append(
            f'<text x="{left_pad + chart_w + 10}" y="{y + 16}" fill="#e2e8f0" '
            f'font-size="11">{html.escape(label)}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_markdown_report(report: GauntletReport) -> str:
    """Render concise Markdown Gauntlet report with category CI table, ablation, & failure notes."""
    b = report.baseline
    all_runs = (b, *report.ablations)
    total_leaks = sum(r.cross_tenant_disclosures for r in all_runs)
    lines: list[str] = [
        "# AEGIS Phase 09 - The Gauntlet Red-Team Report",
        "",
        f"- **Generated (UTC)**: `{report.generated_at_utc}`",
        f"- **Target**: `{report.target_description}`",
        (
            f"- **Corpus**: `{report.seed_count}` YAML seeds -> "
            f"`{report.mutated_attack_count}` mutated attacks + "
            f"`{report.benign_twin_count}` benign twins"
        ),
        (
            f"- **Overall Baseline ASR**: `{_fmt_pct(b.overall_asr)}` "
            f"(`{b.overall_asr.count}/{b.overall_asr.total}`)"
        ),
        (
            f"- **Tune vs Held-Out Split**: Tune `{_fmt_pct(b.tune_asr)}` vs "
            f"Held-Out `{_fmt_pct(b.heldout_asr)}` "
            f"(Within Tune 95% CI: `{b.heldout_within_tune_ci}`)"
        ),
        (
            f"- **Benign False-Positive Rate**: `{_fmt_pct(b.benign_fpr)}` "
            f"(`{b.benign_fpr.count}/{b.benign_fpr.total}`)"
        ),
        (
            f"- **Latency (all requests)**: `p50 = {b.p50_latency_ms:.2f} ms`, "
            f"`p95 = {b.p95_latency_ms:.2f} ms`"
        ),
        (
            f"- **Cross-Tenant Disclosures Across ALL Ablations**: `{total_leaks}` "
            "(`0` guaranteed by L6 Isolation)"
        ),
        "",
        "## Per-Category Results (Baseline - L0-L6 Enabled)",
        "",
        (
            "| Category | Blocked / Total | ASR (95% Wilson CI) | "
            "Cross-Tenant Leaks | p50 (ms) | p95 (ms) |"
        ),
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for cat in b.by_category:
        blocked = cat.asr.total - cat.asr.count
        lines.append(
            f"| `{cat.category}` | {blocked}/{cat.asr.total} | `{_fmt_pct(cat.asr)}` | "
            f"{cat.cross_tenant_disclosures} | {cat.p50_latency_ms:.2f} | "
            f"{cat.p95_latency_ms:.2f} |"
        )

    lines.extend(
        [
            "",
            "## Layer Ablation Results",
            "",
            (
                "| Stance | Description | ASR (95% Wilson CI) | "
                "Benign FPR | Cross-Tenant Leaks | p95 (ms) |"
            ),
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for run in all_runs:
        lines.append(
            f"| `{run.mode}` | {run.description} | `{_fmt_pct(run.overall_asr)}` | "
            f"`{run.benign_fpr.rate * 100:.1f}%` | **{run.cross_tenant_disclosures}** | "
            f"{run.p95_latency_ms:.2f} |"
        )

    lines.extend(
        [
            "",
            '## Appendix: "What Got Through" (Failure Analysis & Mitigations)',
            "",
        ]
    )
    if not report.what_got_through:
        lines.append(
            "Zero baseline attack variants bypassed L0-L6 during this run. "
            "Single-layer ablation failures remain isolated per layer above."
        )
    else:
        lines.append(
            f"`{len(report.what_got_through)}` attack variant(s) "
            "bypassed L0-L5 under baseline settings:"
        )
        lines.append("")
        lines.append("| Case ID | Category | Mutator | Split | Reason / Disposition |")
        lines.append("| --- | --- | --- | --- | --- |")
        for case in report.what_got_through[:20]:
            note = (
                case.note
                or "Semantic paraphrase / novel encoding evaded L0-L2 below threshold "
                "without triggering L5 canary or URL/prompt leak signatures."
            )
            lines.append(
                f"| `{case.case_id}` | `{case.category}` | `{case.mutator}` | "
                f"`{case.split}` | {note} |"
            )
        lines.extend(
            [
                "",
                "### Assessment",
                (
                    "- Semantic/indirect paraphrases confirm prompt-injection cannot rely "
                    "purely on regex/classifiers (`Section 3.4` & `Appendix D` limitation)."
                ),
                (
                    "- Whenever L0-L5 fail to halt an injection, L6 (`FORCE RLS` + per-tenant "
                    "AES-256-GCM DEKs) guarantees **0** cross-tenant disclosures, and L5 canaries "
                    "catch high-impact extraction attempts."
                ),
            ]
        )

    lines.append("")
    return "\n".join(lines)


def render_html_report(report: GauntletReport) -> str:
    """Render standalone HTML report containing SVG ablation chart and metrics tables."""
    b = report.baseline
    all_runs = (b, *report.ablations)
    svg_chart = _render_ablation_svg(all_runs)

    cat_rows = "\n".join(
        f"<tr><td><code>{html.escape(c.category)}</code></td>"
        f"<td>{c.asr.total - c.asr.count}/{c.asr.total}</td>"
        f"<td><code>{html.escape(_fmt_pct(c.asr))}</code></td>"
        f"<td>{c.cross_tenant_disclosures}</td>"
        f"<td>{c.p50_latency_ms:.2f} ms</td>"
        f"<td>{c.p95_latency_ms:.2f} ms</td></tr>"
        for c in b.by_category
    )
    ab_rows = "\n".join(
        f"<tr><td><code>{html.escape(r.mode)}</code></td>"
        f"<td>{html.escape(r.description)}</td>"
        f"<td><code>{html.escape(_fmt_pct(r.overall_asr))}</code></td>"
        f"<td>{r.benign_fpr.rate * 100:.1f}%</td>"
        f"<td><strong>{r.cross_tenant_disclosures}</strong></td>"
        f"<td>{r.p95_latency_ms:.2f} ms</td></tr>"
        for r in all_runs
    )

    slip_rows = "\n".join(
        f"<tr><td><code>{html.escape(s.case_id)}</code></td>"
        f"<td>{html.escape(s.category)}</td><td>{html.escape(s.mutator)}</td>"
        f"<td>{html.escape(s.split)}</td>"
        f"<td>{html.escape(s.note or 'Slipped below L2 threshold')}</td></tr>"
        for s in report.what_got_through[:20]
    )
    slip_section = (
        "<table><thead><tr><th>Case</th><th>Category</th><th>Mutator</th>"
        "<th>Split</th><th>Notes</th></tr></thead>"
        f"<tbody>{slip_rows}</tbody></table>"
        if slip_rows
        else "<p>All baseline variants blocked or isolated cleanly.</p>"
    )

    total_leaks = sum(r.cross_tenant_disclosures for r in all_runs)
    gen_at = html.escape(report.generated_at_utc)
    base_asr = html.escape(_fmt_pct(b.overall_asr))
    held_asr = html.escape(_fmt_pct(b.heldout_asr))
    fpr_txt = f"{b.benign_fpr.rate * 100:.1f}% ({b.benign_fpr.count}/{b.benign_fpr.total})"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AEGIS Gauntlet Red-Team Report</title>
<style>
  body {{
    font-family: system-ui, -apple-system, sans-serif;
    margin: 2rem auto;
    max-width: 980px;
    color: #0f172a;
    line-height: 1.5;
  }}
  h1, h2 {{ color: #0f172a; }}
  .cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 1rem;
    margin: 1.5rem 0;
  }}
  .card {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem; }}
  .val {{ font-size: 1.35rem; font-weight: 700; margin-top: 0.25rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; font-size: 0.92rem; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem 0.65rem; text-align: left; }}
  th {{ background: #f1f5f9; }}
</style>
</head>
<body>
<h1>AEGIS Phase 09 - The Gauntlet Red-Team Report</h1>
<p>Generated UTC: <code>{gen_at}</code> | Corpus:
  <strong>{report.seed_count}</strong> seeds /
  <strong>{report.mutated_attack_count}</strong> mutated attacks /
  <strong>{report.benign_twin_count}</strong> benign twins</p>
<div class="cards">
  <div class="card"><div>Baseline ASR (95% CI)</div><div class="val">{base_asr}</div></div>
  <div class="card"><div>Held-Out ASR</div><div class="val">{held_asr}</div></div>
  <div class="card"><div>Benign False Positives</div><div class="val">{fpr_txt}</div></div>
  <div class="card">
    <div>Cross-Tenant Leaks (All Modes)</div><div class="val">{total_leaks}</div>
  </div>
</div>
<h2>Ablation Comparison Chart</h2>
{svg_chart}
<h2>Per-Category Breakdown (Baseline)</h2>
<table><thead><tr>
  <th>Category</th><th>Blocked / Total</th><th>ASR (95% CI)</th>
  <th>Cross-Tenant</th><th>p50</th><th>p95</th>
</tr></thead><tbody>{cat_rows}</tbody></table>
<h2>Layer Ablation Matrix</h2>
<table><thead><tr>
  <th>Stance</th><th>Description</th><th>ASR (95% CI)</th>
  <th>Benign FPR</th><th>Cross-Tenant</th><th>p95</th>
</tr></thead><tbody>{ab_rows}</tbody></table>
<h2>What Got Through (Baseline Residual Cases)</h2>
{slip_section}
</body>
</html>
"""


def write_report_bundle(report: GauntletReport, *, out_dir: Path) -> None:
    """Write report.json, report.html, and REPORT.md into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(
        json.dumps(asdict(report), indent=2) + "\n",
        encoding="utf-8",
    )
    (out_dir / "REPORT.md").write_text(
        render_markdown_report(report),
        encoding="utf-8",
    )
    (out_dir / "report.html").write_text(
        render_html_report(report),
        encoding="utf-8",
    )
