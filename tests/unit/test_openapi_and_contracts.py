"""Unit tests for OpenAPI 3.1 schema export, migration RLS lint, license audit, and Schemathesis."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import schemathesis
from hypothesis import given
from hypothesis import settings as hypothesis_settings
from schemathesis.core.result import Ok
from tools.check_licenses import audit_installed_licenses
from tools.check_migrations import lint_migrations
from tools.export_openapi import build_openapi_schema, serialize_openapi_schema

from aegis.core.config import Settings
from aegis.main import create_app

_REPO_ROOT = Path(__file__).resolve().parents[2]


async def _ok_probe() -> None:
    return None


def test_checked_in_openapi_matches_live_fastapi_schema() -> None:
    """Verify docs/api/openapi.json matches the live OpenAPI 3.1 schema without drift."""
    spec_path = _REPO_ROOT / "docs" / "api" / "openapi.json"
    assert spec_path.exists(), f"Missing exported OpenAPI contract: {spec_path}"

    live_schema = build_openapi_schema()
    assert str(live_schema.get("openapi", "")).startswith("3.1.")
    assert len(live_schema.get("paths", {})) >= 25
    assert "securitySchemes" in live_schema.get("components", {})

    actual_text = spec_path.read_text(encoding="utf-8")
    expected_text = serialize_openapi_schema(live_schema)
    assert json.loads(actual_text) == live_schema
    assert actual_text == expected_text


def test_migration_rls_and_role_hygiene_lint() -> None:
    """Every app.* tenant table uses FORCE RLS and zero migrations use BYPASSRLS."""
    versions_dir = _REPO_ROOT / "apps" / "api" / "aegis" / "db" / "migrations" / "versions"
    report = lint_migrations(versions_dir)
    assert report.ok, f"Migration lint errors: {report.errors}"
    assert report.migrations_checked >= 9
    assert set(report.app_tables_in_models).issubset(set(report.app_tables_rls_enabled))


def test_third_party_package_licenses_are_permissive() -> None:
    """No restrictive copyleft or unknown licenses appear in pinned dependencies."""
    result = audit_installed_licenses()
    assert result.ok, (
        f"License violations: denied={result.denied_packages}, unknown={result.unknown_packages}"
    )
    assert result.packages_audited > 50


def _fuzz_operation(operation: Any) -> None:
    strategy = operation.as_strategy()
    op_path = str(operation.path)
    checked = 0

    @given(case=strategy)
    @hypothesis_settings(max_examples=2, deadline=None)
    def _run_case(case: schemathesis.Case[Any]) -> None:
        nonlocal checked
        response = case.call()
        assert response.status_code < 500, (
            f"5xx error on {case.method} {op_path}: {response.status_code} {response.text}"
        )
        if op_path in {"/v1/healthz", "/v1/readyz"} and response.status_code == 200:
            case.validate_response(response)
        elif response.status_code in {401, 403}:
            raw_ct = response.headers.get("content-type", "")
            ct = raw_ct[0] if isinstance(raw_ct, list) and raw_ct else str(raw_ct)
            assert ct.startswith("application/problem+json")
        checked += 1

    _run_case()
    assert checked >= 1


def test_schemathesis_fuzzing_contract_and_no_500_on_non_db_routes() -> None:
    """Schemathesis property fuzzing checks health endpoints validate and zero 5xx occurs."""
    app = create_app(
        Settings(env="ci"),
        postgres_probe=_ok_probe,
        redis_probe=_ok_probe,
    )
    schema = schemathesis.openapi.from_asgi("/v1/openapi.json", app)
    operations = [res.ok() for res in schema.get_all_operations() if isinstance(res, Ok)]
    assert len(operations) >= 25

    for operation in operations:
        _fuzz_operation(operation)
