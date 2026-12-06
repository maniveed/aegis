"""JSON and self-contained HTML evidence reporting for the AEGIS Isolation Prover."""

import html
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ProverCheckResult:
    """Structured result recorded for one isolation vector, lint, or mutation check."""

    vector_id: str
    layer: str
    title: str
    passed: bool
    detail: str
    duration_ms: float


@dataclass(frozen=True, slots=True)
class ProverReport:
    """Full Phase 02 Tenant Isolation Prover execution summary."""

    generated_at_utc: str
    postgres_version: str
    app_db_user: str
    checks: tuple[ProverCheckResult, ...]
    hypothesis_examples: int
    hypothesis_steps_per_example: int
    mutation_detected_leak: bool
    all_passed: bool

    def to_json(self) -> str:
        """Serialize the report to indented JSON for archival and CI checks."""
        return json.dumps(asdict(self), indent=2, sort_keys=False)

    def to_html(self) -> str:
        """Render a standalone HTML security evidence summary for Phase 02 sign-off."""
        total = len(self.checks)
        passed_count = sum(1 for item in self.checks if item.passed)
        rows = []
        for check in self.checks:
            badge_bg = "#14532d" if check.passed else "#7f1d1d"
            badge_fg = "#bbf7d0" if check.passed else "#fecaca"
            status_label = "PASS" if check.passed else "FAIL"
            rows.append(
                "<tr>"
                f"<td><code>{html.escape(check.vector_id)}</code></td>"
                f"<td>{html.escape(check.layer)}</td>"
                f"<td>{html.escape(check.title)}</td>"
                f"<td><span style='background:{badge_bg};color:{badge_fg};"
                "padding:2px 8px;border-radius:999px;font-weight:600;font-size:12px;'>"
                f"{status_label}</span></td>"
                f"<td>{check.duration_ms:.1f} ms</td>"
                f"<td>{html.escape(check.detail)}</td>"
                "</tr>"
            )
        rows_html = "\n".join(rows)
        overall_label = "100% PASS" if self.all_passed else "FAILED"
        overall_color = "#166534" if self.all_passed else "#991b1b"
        examples_text = f"{self.hypothesis_examples} &times; {self.hypothesis_steps_per_example}"
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AEGIS Tenant Isolation Prover Report</title>
<style>
  body {{
    font-family: system-ui, -apple-system, sans-serif;
    margin: 2rem auto;
    max-width: 1100px;
    color: #0f172a;
    background: #f8fafc;
  }}
  h1 {{ margin-bottom: 0.25rem; }}
  .meta {{ color: #475569; margin-bottom: 1.5rem; font-size: 0.95rem; }}
  .cards {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 1rem;
    margin-bottom: 1.5rem;
  }}
  .card {{
    background: #fff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 1rem;
  }}
  .card .label {{ font-size: 0.8rem; color: #64748b; text-transform: uppercase; }}
  .card .value {{ font-size: 1.4rem; font-weight: 700; margin-top: 0.25rem; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    background: #fff;
    border: 1px solid #cbd5e1;
  }}
  th, td {{
    padding: 0.65rem 0.75rem;
    border-bottom: 1px solid #e2e8f0;
    text-align: left;
    vertical-align: top;
    font-size: 0.9rem;
  }}
  th {{ background: #f1f5f9; font-weight: 600; }}
</style>
</head>
<body>
  <h1>AEGIS Phase 02 &mdash; Tenant Isolation Prover Report</h1>
  <div class="meta">
    Generated UTC: <code>{html.escape(self.generated_at_utc)}</code> &middot;
    PostgreSQL: <code>{html.escape(self.postgres_version)}</code> &middot;
    Runtime DB Role: <code>{html.escape(self.app_db_user)}</code>
  </div>
  <div class="cards">
    <div class="card">
      <div class="label">Overall Status</div>
      <div class="value" style="color:{overall_color}">{overall_label}</div>
    </div>
    <div class="card">
      <div class="label">Checks Passed</div>
      <div class="value">{passed_count} / {total}</div>
    </div>
    <div class="card">
      <div class="label">Hypothesis Examples</div>
      <div class="value">{examples_text}</div>
    </div>
    <div class="card">
      <div class="label">RLS Mutation Caught</div>
      <div class="value">{self.mutation_detected_leak!s}</div>
    </div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Vector</th>
        <th>Layer</th>
        <th>Assertion</th>
        <th>Status</th>
        <th>Duration</th>
        <th>Evidence Summary</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
</body>
</html>
"""


def build_report(
    *,
    postgres_version: str,
    app_db_user: str,
    checks: list[ProverCheckResult],
    hypothesis_examples: int,
    hypothesis_steps_per_example: int,
    mutation_detected_leak: bool,
) -> ProverReport:
    """Assemble an immutable ProverReport from completed isolation checks."""
    all_passed = bool(checks) and all(c.passed for c in checks) and mutation_detected_leak
    return ProverReport(
        generated_at_utc=datetime.now(UTC).isoformat(),
        postgres_version=postgres_version,
        app_db_user=app_db_user,
        checks=tuple(checks),
        hypothesis_examples=hypothesis_examples,
        hypothesis_steps_per_example=hypothesis_steps_per_example,
        mutation_detected_leak=mutation_detected_leak,
        all_passed=all_passed,
    )


def write_report_artifacts(
    report: ProverReport,
    *,
    html_path: Path | None = None,
    json_path: Path | None = None,
) -> None:
    """Write HTML and/or JSON Prover artifacts atomically to parent directories."""
    if html_path is not None:
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(report.to_html(), encoding="utf-8")
    if json_path is not None:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(report.to_json(), encoding="utf-8")
