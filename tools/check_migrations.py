"""Static Alembic migration and ORM tenant-isolation linter for CI enforcement."""

from __future__ import annotations

import argparse
import ast
import re
from dataclasses import dataclass
from pathlib import Path

from aegis.db.models import Base

DEFAULT_VERSIONS_DIR = Path("apps/api/aegis/db/migrations/versions")

_DISALLOWED_PRIVILEGE_RE = re.compile(r"\b(?:BYPASSRLS|SUPERUSER)\b", re.IGNORECASE)
_ALLOWED_PRIVILEGE_RE = re.compile(r"\b(?:NOBYPASSRLS|NOSUPERUSER)\b", re.IGNORECASE)
_EXPLICIT_FORCE_RLS_RE = re.compile(
    r"ALTER\s+TABLE\s+app\.([a-z][a-z0-9_]*)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class MigrationAuditReport:
    """Summary of ORM and Alembic migration RLS enforcement checks."""

    migrations_checked: int
    app_tables_in_models: tuple[str, ...]
    app_tables_created: tuple[str, ...]
    app_tables_rls_enabled: tuple[str, ...]
    errors: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.errors


def _extract_string_tuple(node: ast.AST) -> list[str] | None:
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        values: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                values.append(elt.value)
            else:
                return None
        return values
    return None


def _resolve_rls_call_tables(
    call: ast.Call,
    constants: dict[str, list[str]],
    loop_vars: dict[str, str],
) -> tuple[list[str], str]:
    schema = "app"
    for kw in call.keywords:
        if (
            kw.arg == "schema"
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ):
            schema = kw.value.value

    if not call.args:
        return [], schema

    first = call.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return [first.value], schema
    if isinstance(first, ast.Name):
        if first.id in loop_vars and loop_vars[first.id] in constants:
            return list(constants[loop_vars[first.id]]), schema
        if first.id in constants:
            return list(constants[first.id]), schema
    return [], schema


def _find_keyword_str(call: ast.Call, name: str) -> str | None:
    for kw in call.keywords:
        if (
            kw.arg == name
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ):
            return kw.value.value
    return None


def lint_migrations(versions_dir: Path = DEFAULT_VERSIONS_DIR) -> MigrationAuditReport:
    """Verify every app.* tenant table uses FORCE RLS and no migration grants BYPASSRLS."""
    errors: list[str] = []
    migration_files = sorted(
        path for path in versions_dir.glob("*.py") if path.name != "__init__.py"
    )
    if not migration_files:
        errors.append(f"No migration files found under {versions_dir}")

    app_tables_created: set[str] = set()
    app_tables_rls_enabled: set[str] = set()

    for path in migration_files:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))

        constants: dict[str, list[str]] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    extracted = _extract_string_tuple(node.value)
                    if extracted is not None:
                        constants[target.id] = extracted
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.value is not None
            ):
                extracted = _extract_string_tuple(node.value)
                if extracted is not None:
                    constants[node.target.id] = extracted

        upgrade_fn = next(
            (
                node
                for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name == "upgrade"
            ),
            None,
        )
        downgrade_fn = next(
            (
                node
                for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name == "downgrade"
            ),
            None,
        )
        if upgrade_fn is None:
            errors.append(f"{path.name}: missing upgrade() function")
            continue
        if downgrade_fn is None:
            errors.append(f"{path.name}: missing downgrade() function")

        loop_vars: dict[str, str] = {}
        file_app_tables: set[str] = set()
        for subnode in ast.walk(upgrade_fn):
            if (
                isinstance(subnode, ast.For)
                and isinstance(subnode.target, ast.Name)
                and isinstance(subnode.iter, ast.Name)
                and subnode.iter.id in constants
            ):
                loop_vars[subnode.target.id] = subnode.iter.id

        for subnode in ast.walk(upgrade_fn):
            if not isinstance(subnode, ast.Call):
                continue

            func = subnode.func
            if isinstance(func, ast.Attribute) and func.attr == "create_table":
                if (
                    subnode.args
                    and isinstance(subnode.args[0], ast.Constant)
                    and isinstance(subnode.args[0].value, str)
                    and _find_keyword_str(subnode, "schema") == "app"
                ):
                    table_name = subnode.args[0].value
                    app_tables_created.add(table_name)
                    file_app_tables.add(table_name)

            elif isinstance(func, ast.Name) and func.id == "enable_tenant_rls":
                tables, schema = _resolve_rls_call_tables(subnode, constants, loop_vars)
                if schema == "app":
                    app_tables_rls_enabled.update(tables)

            elif (
                isinstance(func, ast.Attribute)
                and func.attr == "execute"
                and subnode.args
                and isinstance(subnode.args[0], ast.Constant)
                and isinstance(subnode.args[0].value, str)
            ):
                sql_literal = subnode.args[0].value
                for match in _EXPLICIT_FORCE_RLS_RE.finditer(sql_literal):
                    app_tables_rls_enabled.add(match.group(1))

                cleaned = _ALLOWED_PRIVILEGE_RE.sub("", sql_literal)
                if _DISALLOWED_PRIVILEGE_RE.search(cleaned):
                    errors.append(
                        f"{path.name}:{subnode.lineno}: disallowed BYPASSRLS/SUPERUSER SQL clause"
                    )
                if "DISABLE ROW LEVEL SECURITY" in sql_literal.upper():
                    errors.append(f"{path.name}:{subnode.lineno}: upgrade() cannot disable RLS")

        if (
            file_app_tables
            and path.name != "0002_identity_tables.py"
            and not file_app_tables.issubset(app_tables_rls_enabled)
        ):
            missing_in_file = sorted(file_app_tables - app_tables_rls_enabled)
            errors.append(f"{path.name}: app.* tables created without FORCE RLS: {missing_in_file}")

    model_app_tables: set[str] = set()
    for full_name, table in Base.metadata.tables.items():
        if table.schema == "app":
            model_app_tables.add(table.name)
            if "tenant_id" not in table.c:
                errors.append(f"ORM model {full_name} is in schema 'app' but lacks tenant_id")
            elif table.c["tenant_id"].nullable:
                errors.append(f"ORM model {full_name}.tenant_id must be NOT NULL")

    missing_rls_for_models = sorted(model_app_tables - app_tables_rls_enabled)
    if missing_rls_for_models:
        errors.append(
            f"Model app.* tables lacking FORCE RLS in migrations: {missing_rls_for_models}"
        )

    missing_creation = sorted(model_app_tables - app_tables_created)
    if missing_creation:
        errors.append(f"Model app.* tables missing op.create_table migration: {missing_creation}")

    return MigrationAuditReport(
        migrations_checked=len(migration_files),
        app_tables_in_models=tuple(sorted(model_app_tables)),
        app_tables_created=tuple(sorted(app_tables_created)),
        app_tables_rls_enabled=tuple(sorted(app_tables_rls_enabled)),
        errors=tuple(errors),
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint checking migration RLS coverage and role privilege hygiene."""
    parser = argparse.ArgumentParser(description="Lint Alembic migrations for FORCE RLS coverage.")
    parser.add_argument("--versions-dir", default=str(DEFAULT_VERSIONS_DIR))
    args = parser.parse_args(argv)
    report = lint_migrations(Path(args.versions_dir))
    if not report.ok:
        for err in report.errors:
            print(f"ERROR: {err}")
        return 1
    print(
        f"Migration RLS check passed: {report.migrations_checked} migrations, "
        f"{len(report.app_tables_rls_enabled)} app.* tables enforced with FORCE RLS."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
