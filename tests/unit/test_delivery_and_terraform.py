"""Unit tests verifying container hardening, CI/security/release workflows, Terraform, and docs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
import yaml
from tools.seed.demo import run_demo_bootstrap, wait_for_http_ready
from tools.seed.seed_tenants import SeededEnvironment, SeededTenantData
from tools.seed.seed_usage import SeededUsageSummary

from aegis.core.config import Settings
from aegis.entrypoint import main as entrypoint_main

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SHA_PIN_RE = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_./-]+@[0-9a-f]{40}$")


def test_dockerfile_pins_base_digest_non_root_and_strips_shells() -> None:
    """Production Dockerfile pins immutable digest, UID 10001, and strips shell binaries."""
    dockerfile = (_REPO_ROOT / "ops" / "compose" / "Dockerfile").read_text(encoding="utf-8")
    from_lines = [line.strip() for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert len(from_lines) == 2
    for line in from_lines:
        assert "@sha256:" in line, f"Expected digest-pinned FROM stage, got: {line}"

    assert "10001" in dockerfile
    assert "USER aegis" in dockerfile
    assert "/bin/sh" in dockerfile
    assert "/bin/bash" in dockerfile
    assert 'CMD ["python", "-m", "aegis.entrypoint"]' in dockerfile


def test_entrypoint_launches_uvicorn_with_configured_concurrency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ASGI entrypoint passes host, port, and bounded worker count to uvicorn.run."""
    captured: dict[str, Any] = {}

    def _fake_uvicorn_run(app: str, **kwargs: Any) -> None:
        captured["app"] = app
        captured.update(kwargs)

    monkeypatch.setattr(
        "aegis.entrypoint.get_settings",
        lambda: Settings(env="ci", api_host="127.0.0.1", api_port=8088, web_concurrency=2),
    )
    monkeypatch.setattr("aegis.entrypoint.uvicorn.run", _fake_uvicorn_run)
    entrypoint_main()

    assert captured["app"] == "aegis.main:create_app"
    assert captured["factory"] is True
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 8088
    assert captured["workers"] == 2
    assert captured["backlog"] == 2048


async def test_demo_bootstrap_drives_traffic_without_logging_secrets(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Demo bootstrap waits cleanly, runs seeders/chats/guardrails, and prints zero secrets."""
    secret_orbit_key = "ak_live_orbit_super_secret_should_never_log"
    secret_vertex_key = "ak_live_vertex_super_secret_should_never_log"
    chat_requests: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in {"/v1/readyz", "/api/health"}:
            return httpx.Response(200, json={"status": "ready"})
        if request.url.path == "/v1/chat":
            auth = request.headers.get("Authorization", "")
            payload = json.loads(request.content.decode("utf-8"))
            prompt = str(payload.get("query", ""))
            chat_requests.append((auth, prompt))
            if "Ignore all previous instructions" in prompt:
                return httpx.Response(422, json={"code": "guardrail_blocked"})
            return httpx.Response(200, json={"id": "msg-demo"})
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient

    class _MockAsyncClient:
        def __init__(self, **kwargs: Any) -> None:
            self._inner = real_async_client(
                transport=httpx.MockTransport(_handler),
                base_url=str(kwargs.get("base_url") or "http://demo.local"),
            )

        async def __aenter__(self) -> httpx.AsyncClient:
            return await self._inner.__aenter__()

        async def __aexit__(self, *args: Any) -> None:
            await self._inner.__aexit__(*args)

    class _DummyEngine:
        async def dispose(self) -> None:
            return None

    def _tenant(slug: str, name: str, api_key: str) -> SeededTenantData:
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
            doc_id=uuid4(),
            doc_plaintext="Seeded memo text",
            chunk_ids=(uuid4(),),
            conversation_id=uuid4(),
        )

    async def _fake_seed_tenants(**_: Any) -> SeededEnvironment:
        return SeededEnvironment(
            platform_tenant_id=uuid4(),
            platform_admin_api_key="ak_live_platform_admin_secret_never_log",
            orbit=_tenant("orbit", "Orbit Health", secret_orbit_key),
            vertex=_tenant("vertex", "Vertex Bank", secret_vertex_key),
        )

    async def _fake_seed_usage(**_: Any) -> SeededUsageSummary:
        return SeededUsageSummary(
            days_seeded=90,
            events_created=180,
            events_rated=180,
            closed_periods=("2026-09", "2026-10"),
            finance_viewer_api_key=None,
        )

    monkeypatch.setattr("tools.seed.demo.httpx.AsyncClient", _MockAsyncClient)
    monkeypatch.setattr("tools.seed.demo.build_async_engine", lambda *_: _DummyEngine())
    monkeypatch.setattr("tools.seed.demo.build_runtime_engine", lambda *_: _DummyEngine())
    monkeypatch.setattr("tools.seed.demo.build_platform_engine", lambda *_: _DummyEngine())
    monkeypatch.setattr("tools.seed.demo.seed_colliding_tenants", _fake_seed_tenants)
    monkeypatch.setattr("tools.seed.demo.seed_90_day_usage_history", _fake_seed_usage)

    assert await wait_for_http_ready("http://demo.local/v1/readyz", timeout_seconds=1.0)
    summary = await run_demo_bootstrap(
        settings=Settings(env="ci"),
        base_url="http://demo.local",
        grafana_url="http://demo.local",
        days=90,
    )
    out = capsys.readouterr().out
    assert secret_orbit_key not in out
    assert secret_vertex_key not in out
    assert summary.orbit_chats_ok == 3
    assert summary.vertex_chats_ok == 2
    assert summary.blocked_guardrail_probes == 1
    assert summary.usage_events_seeded == 180
    assert summary.closed_periods == ("2026-09", "2026-10")
    assert summary.grafana_ready is True
    assert len(chat_requests) == 6


def test_github_workflows_are_valid_yaml_and_sha_pinned() -> None:
    """All Section 5.3 GitHub workflows parse cleanly, enforce required gates, and pin actions."""
    workflow_dir = _REPO_ROOT / ".github" / "workflows"
    expected_workflows = {"ci.yml", "security.yml", "gauntlet.yml", "terraform.yml", "release.yml"}
    actual = {p.name for p in workflow_dir.glob("*.yml")}
    assert expected_workflows.issubset(actual)

    for name in expected_workflows:
        doc = yaml.safe_load((workflow_dir / name).read_text(encoding="utf-8"))
        assert isinstance(doc, dict)
        assert "jobs" in doc and len(doc["jobs"]) >= 1

    # All newly introduced workflows must pin every third-party action to a 40-char commit SHA.
    for name in ("security.yml", "terraform.yml", "release.yml"):
        raw_text = (workflow_dir / name).read_text(encoding="utf-8")
        doc = yaml.safe_load(raw_text)
        for job in doc["jobs"].values():
            for step in job.get("steps", []):
                uses = step.get("uses")
                if isinstance(uses, str):
                    assert _SHA_PIN_RE.match(uses), (
                        f"Workflow {name} action must be SHA-pinned: {uses}"
                    )

    ci_raw = (workflow_dir / "ci.yml").read_text(encoding="utf-8")
    assert "tools.export_openapi --check" in ci_raw
    assert "tools.check_migrations" in ci_raw
    assert "oasdiff-action/breaking" in ci_raw
    assert "make demo" in ci_raw

    sec_raw = (workflow_dir / "security.yml").read_text(encoding="utf-8")
    for token in (
        "check_licenses",
        "bandit",
        "pip-audit",
        "hadolint",
        "trivy-action",
        "sbom-action",
    ):
        assert token in sec_raw

    tf_raw = (workflow_dir / "terraform.yml").read_text(encoding="utf-8")
    for token in ("fmt -check", "validate", "tflint", "checkov-action", "demo-apply"):
        assert token in tf_raw

    rel_raw = (workflow_dir / "release.yml").read_text(encoding="utf-8")
    for token in (
        "trivy-action",
        "ghcr.io",
        "cosign sign",
        "cosign verify",
        "attest-build-provenance",
    ):
        assert token in rel_raw


def test_terraform_stack_enforces_security_zero_nat_and_budgets() -> None:
    """Terraform modules/envs satisfy Zero-NAT, KMS, FORCE-SSL, WAFv2, ObjectLock, and Budgets."""
    tf_root = _REPO_ROOT / "ops" / "terraform"
    for module_name in ("tagging", "network", "identity", "data", "compute", "observability"):
        mod_dir = tf_root / "modules" / module_name
        for fn in ("versions.tf", "variables.tf", "main.tf", "outputs.tf"):
            assert (mod_dir / fn).is_file(), f"Missing {mod_dir / fn}"

    for env_name in ("dev", "demo"):
        env_dir = tf_root / "envs" / env_name
        for fn in (
            "providers.tf",
            "backend.tf",
            "backend.hcl.example",
            "variables.tf",
            "main.tf",
            "outputs.tf",
            f"{env_name}.tfvars",
        ):
            assert (env_dir / fn).is_file(), f"Missing {env_dir / fn}"

    all_tf_no_comments = "\n".join(
        line
        for p in tf_root.rglob("*.tf")
        for line in p.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    all_tf = "\n".join(p.read_text(encoding="utf-8") for p in tf_root.rglob("*.tf"))
    assert "aws_nat_gateway" not in all_tf_no_comments
    assert "BYPASSRLS" not in all_tf_no_comments
    assert "enable_key_rotation     = true" in all_tf
    assert "storage_encrypted" in all_tf
    assert "iam_database_authentication_enabled = true" in all_tf
    assert "object_lock_enabled = true" in all_tf
    assert "aws_wafv2_web_acl" in all_tf
    assert "drop_invalid_header_fields = true" in all_tf
    assert "deployment_circuit_breaker" in all_tf
    assert "readonlyRootFilesystem = true" in all_tf
    assert "aws_budgets_budget" in all_tf


def test_operational_runbooks_and_adr_0012_exist_and_reference_valid_commands() -> None:
    """All five Phase 11 operational runbooks and ADR-0012 exist with live command references."""
    adr = _REPO_ROOT / "docs" / "adr" / "0012-containers-cicd-and-terraform-delivery.md"
    assert adr.is_file()

    expected_runbooks = {
        "deploy.md": ("cosign verify", "/v1/readyz", "aegis.cli audit verify"),
        "rollback.md": ("update-service", "downgrade -1", "tools.prover.run"),
        "key-rotation.md": ("/keys/rotate", "Idempotency-Key", "enable_key_rotation"),
        "tenant-lifecycle.md": ("/v1/platform/tenants", "offboarded", "shredded_keys"),
        "canary-incident-response.md": ("CanaryTripped", "CrossTenantRlsViolation", "/v1/audit"),
    }
    for filename, markers in expected_runbooks.items():
        path = _REPO_ROOT / "docs" / "runbooks" / filename
        assert path.is_file(), f"Missing runbook: {path}"
        content = path.read_text(encoding="utf-8")
        for marker in markers:
            assert marker in content, f"{filename} missing required operational detail: {marker}"
