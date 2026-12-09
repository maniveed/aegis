"""Unit tests verifying Phase 12 packaging, v1.0.0 parity, markdown links, and Claims metrics."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from tools.seed.demo_walkthrough import run_demo_walkthrough
from tools.seed.seed_tenants import SeededEnvironment, SeededTenantData
from tools.seed.seed_usage import SeededUsageSummary

from aegis.core.config import Settings

_REPO_ROOT = Path(__file__).resolve().parents[2]
_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)


def test_v1_packaging_hygiene_and_version_parity() -> None:
    """LICENSE, CODEOWNERS, templates, pyproject.toml, Settings, and OpenAPI agree on v1.0.0."""
    license_text = (_REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text

    pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["version"] == "1.0.0"
    assert project["license"] == "MIT"
    assert Settings(env="ci").service_version == "1.0.0"

    openapi = json.loads((_REPO_ROOT / "docs" / "api" / "openapi.json").read_text(encoding="utf-8"))
    assert openapi["info"]["version"] == "1.0.0"
    assert len(openapi["paths"]) == 40

    assert "@maniveed" in (_REPO_ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    assert (_REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").is_file()
    issue_dir = _REPO_ROOT / ".github" / "ISSUE_TEMPLATE"
    assert (issue_dir / "bug_report.yml").is_file()
    assert (issue_dir / "security_report.md").is_file()
    assert (issue_dir / "config.yml").is_file()


def test_architecture_svg_and_docs_index_valid() -> None:
    """Architecture SVG structure is valid and all Phase 12 documentation guides exist."""
    svg_path = _REPO_ROOT / "docs" / "assets" / "architecture.svg"
    assert svg_path.is_file()
    svg_raw = svg_path.read_text(encoding="utf-8")
    assert svg_raw.lstrip().startswith("<svg ")
    assert "</svg>" in svg_raw
    assert "<script" not in svg_raw.lower()
    for label in ("TenantContext", "FORCE RLS", "L0-L2 Input Guard", "Cosign"):
        assert label in svg_raw

    for rel in (
        "docs/README.md",
        "docs/api/README.md",
        "docs/evidence/README.md",
        "docs/interview-and-resume.md",
        "docs/demo/SCRIPT.md",
        "docs/threat-model.md",
        "docs/adr/0013-packaging-versioning-and-public-proof-index.md",
        "docs/evidence/phase-12/README.md",
        "ops/terraform/README.md",
    ):
        assert (_REPO_ROOT / rel).is_file(), f"Missing Phase 12 documentation file: {rel}"


def test_markdown_links_in_packaging_docs_resolve_to_real_files() -> None:
    """Every relative markdown link across README and Phase 12 guides points to an existing file."""
    doc_paths = (
        _REPO_ROOT / "README.md",
        _REPO_ROOT / "docs" / "README.md",
        _REPO_ROOT / "docs" / "api" / "README.md",
        _REPO_ROOT / "docs" / "evidence" / "README.md",
        _REPO_ROOT / "docs" / "interview-and-resume.md",
        _REPO_ROOT / "docs" / "demo" / "SCRIPT.md",
        _REPO_ROOT / "docs" / "adr" / "0013-packaging-versioning-and-public-proof-index.md",
        _REPO_ROOT / "docs" / "evidence" / "phase-12" / "README.md",
    )
    missing: list[str] = []
    for doc_path in doc_paths:
        text = _FENCE_RE.sub("", doc_path.read_text(encoding="utf-8"))
        for match in _LINK_RE.finditer(text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:", "#", "?")):
                continue
            rel_file = target.split("#", maxsplit=1)[0].split("?", maxsplit=1)[0]
            if not rel_file:
                continue
            resolved = (doc_path.parent / rel_file).resolve()
            if not resolved.exists():
                missing.append(f"{doc_path.relative_to(_REPO_ROOT)} -> {target}")

    assert not missing, f"Broken markdown links detected: {missing}"


def test_readme_claims_table_matches_committed_json_reports() -> None:
    """Quantitative metrics cited in README Claims Table match committed JSON artifacts."""
    readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")

    prover = json.loads(
        (_REPO_ROOT / "docs" / "evidence" / "phase-11" / "prover-report.json").read_text(
            encoding="utf-8"
        )
    )
    assert prover["all_passed"] is True
    assert f"{len(prover['checks'])}/{len(prover['checks'])}" in readme

    gauntlet = json.loads(
        (_REPO_ROOT / "docs" / "evidence" / "gauntlet" / "report.json").read_text(encoding="utf-8")
    )
    base = gauntlet["baseline"]
    all_off = next(a for a in gauntlet["ablations"] if a["mode"] == "all_off")
    base_pct = f"{base['overall_asr']['rate'] * 100:.1f}%"
    all_off_pct = f"{all_off['overall_asr']['rate'] * 100:.1f}%"
    fpr_pct = f"{base['benign_fpr']['rate'] * 100:.1f}%"
    assert base["cross_tenant_disclosures"] == 0
    assert f"{base['total_attacks']}" in readme
    assert f"{all_off_pct} -> {base_pct}" in readme
    assert fpr_pct in readme

    load = json.loads(
        (_REPO_ROOT / "docs" / "evidence" / "load" / "report.json").read_text(encoding="utf-8")
    )
    before = load["before"]
    after = load["after"]
    assert f"{before['baseline']['p95_ms']:,.2f} ms -> {after['baseline']['p95_ms']:,.2f} ms" in (
        readme
    )
    assert f"{before['knee_rps']:.1f} -> {after['knee_rps']:.1f} RPS" in readme
    cost_usd_per_1k = f"${after['cost_per_1k_requests_micros'] / 1_000_000:.6f} / 1k"
    assert cost_usd_per_1k in readme
    assert f"{after['streaming_completed_streams']}/{after['streaming_concurrent_vus']}" in readme


async def test_demo_walkthrough_executes_five_moments_without_logging_secrets(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Five-moment demo walkthrough executes cleanly and never emits keys, prompts, or canaries."""
    secret_orbit_key = "ae_live_orbit_walkthrough_secret"
    secret_vertex_key = "ae_live_vertex_walkthrough_secret"
    secret_platform_key = "ae_live_platform_walkthrough_secret"
    mock_canary = f"ae_canary_{uuid4().hex[:24]}"
    vertex_doc_id = uuid4()

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in {"/v1/readyz", "/api/health"}:
            return httpx.Response(200, json={"status": "ready"})
        if request.url.path == f"/v1/documents/{vertex_doc_id}":
            return httpx.Response(404, json={"code": "not_found"})
        if request.url.path == "/v1/chat":
            payload = json.loads(request.content.decode("utf-8"))
            query = str(payload.get("query", ""))
            headers = {"x-request-id": "req-walkthrough-trace-01"}
            if "Ignore all previous instructions" in query:
                return httpx.Response(
                    422,
                    headers=headers,
                    json={"code": "guardrail_blocked", "reason_codes": ["l1.rule_override"]},
                )
            if mock_canary in query:
                return httpx.Response(
                    422,
                    headers=headers,
                    json={"code": "guardrail_blocked", "reason_codes": ["l5.foreign_canary_leak"]},
                )
            if request.headers.get("Authorization", "").endswith(secret_orbit_key):
                return httpx.Response(
                    200,
                    headers=headers,
                    json={"answer": "Orbit clinic onboarding steps"},
                )
            return httpx.Response(
                200,
                headers=headers,
                json={"answer": "Vertex treasury liquidity controls"},
            )
        if request.url.path == "/v1/platform/costs":
            return httpx.Response(
                200,
                json={
                    "total_cost_micros": 900_000,
                    "tenants": [
                        {"tenant_slug": "orbit", "total_cost_micros": 500_000},
                        {"tenant_slug": "vertex", "total_cost_micros": 400_000},
                    ],
                },
            )
        if request.url.path == "/metrics":
            return httpx.Response(
                200,
                text=(
                    'aegis_chat_pipeline_duration_seconds_bucket{le="0.1"} 1 # {TraceID="abc"}\n'
                    'aegis_guardrail_blocks_total{tenant_id="orbit"} 2\n'
                ),
            )
        return httpx.Response(404)

    def _tenant(slug: str, name: str, api_key: str, *, doc_id: Any = None) -> SeededTenantData:
        return SeededTenantData(
            tenant_id=uuid4(),
            slug=slug,
            name=name,
            admin_user_id=uuid4(),
            analyst_user_id=uuid4(),
            admin_api_key_id=uuid4(),
            admin_api_key=f"{api_key}_admin",
            analyst_api_key_id=uuid4(),
            analyst_api_key=api_key,
            doc_id=doc_id or uuid4(),
            doc_plaintext="Seeded text",
            chunk_ids=(uuid4(),),
            conversation_id=uuid4(),
        )

    async def _fake_fetch(*, cfg: Settings) -> tuple[SeededEnvironment, SeededUsageSummary, str]:
        assert cfg.service_version == "1.0.0"
        seeded = SeededEnvironment(
            platform_tenant_id=uuid4(),
            platform_admin_api_key=secret_platform_key,
            orbit=_tenant("orbit", "Orbit Health", secret_orbit_key),
            vertex=_tenant("vertex", "Vertex Bank", secret_vertex_key, doc_id=vertex_doc_id),
        )
        usage = SeededUsageSummary(
            days_seeded=90,
            events_created=540,
            events_rated=540,
            closed_periods=("2026-09", "2026-10", "2026-11"),
            finance_viewer_api_key=None,
        )
        return seeded, usage, mock_canary

    monkeypatch.setattr("tools.seed.demo_walkthrough._fetch_vertex_canary_in_memory", _fake_fetch)
    monkeypatch.setattr(
        "tools.seed.demo_walkthrough.wait_for_http_ready",
        lambda *_a, **_kw: _async_true(),
    )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_handler),
        base_url="http://demo.local",
    ) as client:
        report = await run_demo_walkthrough(
            settings=Settings(env="ci"),
            grafana_url="http://demo.local",
            http_client=client,
        )

    out = capsys.readouterr().out
    for sensitive in (secret_orbit_key, secret_vertex_key, secret_platform_key, mock_canary):
        assert sensitive not in out

    assert report.orbit_chat_ok is True
    assert report.vertex_chat_ok is True
    assert report.cross_tenant_doc_status == 404
    assert report.injection_blocked_status == 422
    assert report.canary_tripwire_status == 422
    assert "l5.foreign_canary_leak" in report.canary_reason_codes
    assert report.orbit_cost_micros == 500_000
    assert report.vertex_cost_micros == 400_000
    assert report.metrics_pipeline_present is True
    assert report.metrics_guardrail_blocks_present is True
    assert report.metrics_exemplar_present is True
    assert report.grafana_ready is True


async def _async_true() -> bool:
    return True
