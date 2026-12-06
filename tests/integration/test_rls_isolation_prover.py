"""Integration test running the full Phase 02 Tenant Isolation Prover on real Postgres."""

from pathlib import Path

import pytest
from tools.prover.run import run_ephemeral_prover


@pytest.mark.integration
async def test_phase_02_rls_isolation_prover_suite(tmp_path: Path) -> None:
    """Run migration lint, RLS mutation test, 8 attack vectors, and Hypothesis stateful prover."""
    html_out = tmp_path / "prover-report.html"
    json_out = tmp_path / "prover-report.json"

    report = await run_ephemeral_prover(
        html_out=html_out,
        json_out=json_out,
        hypothesis_examples=12,
        hypothesis_steps=8,
    )

    assert html_out.is_file()
    assert json_out.is_file()
    assert "Tenant Isolation Prover Report" in html_out.read_text(encoding="utf-8")
    assert report.mutation_detected_leak is True
    assert report.app_db_user == "aegis_app"
    failures = [check for check in report.checks if not check.passed]
    assert failures == [], f"Prover failures: {failures}"
    assert report.all_passed is True
