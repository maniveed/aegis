"""AST guardrails ensuring repositories never accept tenant_id and ContextVar fails closed."""

import ast
from pathlib import Path

import pytest

from aegis.core.tenancy import require_tenant_id

_FORBIDDEN_PARAM_NAMES = frozenset({"tenant_id", "tid", "org_id", "organization_id"})


def test_repository_functions_never_accept_tenant_id_parameter() -> None:
    """Enforce that every function/method in repositories.py reads tenant via TenantContext."""
    repo_root = Path(__file__).resolve().parents[2]
    repo_file = repo_root / "apps" / "api" / "aegis" / "db" / "repositories.py"
    tree = ast.parse(repo_file.read_text(encoding="utf-8"), filename=str(repo_file))

    offenders: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_args = [
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
            ]
            if node.args.vararg is not None:
                all_args.append(node.args.vararg)
            if node.args.kwarg is not None:
                all_args.append(node.args.kwarg)

            for arg in all_args:
                if arg.arg in _FORBIDDEN_PARAM_NAMES:
                    offenders.append(f"{node.name}:{node.lineno} param={arg.arg}")

    assert offenders == [], f"Repository parameter violation: {offenders}"


def test_require_tenant_id_fails_closed_when_unbound() -> None:
    """Calling repository context helper outside a TenantContext scope raises immediately."""
    with pytest.raises(RuntimeError, match="TenantContext is not bound"):
        require_tenant_id()
