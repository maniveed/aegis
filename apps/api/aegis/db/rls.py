"""Row-Level Security helpers for PostgreSQL tenant tables and CI migration lint."""

import re

from alembic import op

TENANT_ISOLATION_POLICY_NAME = "tenant_isolation"
TENANT_SETTING_KEY = "app.tenant_id"
TENANT_POLICY_EXPR = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid"
_SAFE_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*$")


def _validate_identifier(identifier: str, *, kind: str) -> str:
    if not _SAFE_IDENT_RE.fullmatch(identifier):
        raise ValueError(f"Unsafe SQL {kind} identifier: {identifier!r}")
    return identifier


def build_enable_tenant_rls_statements(
    table_name: str,
    *,
    schema: str = "app",
) -> tuple[str, ...]:
    """Return ordered DDL statements enforcing FORCE RLS and tenant_isolation on a table."""
    safe_schema = _validate_identifier(schema, kind="schema")
    safe_table = _validate_identifier(table_name, kind="table")
    fq_table = f"{safe_schema}.{safe_table}"
    return (
        f"ALTER TABLE {fq_table} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {fq_table} FORCE ROW LEVEL SECURITY",
        f"DROP POLICY IF EXISTS {TENANT_ISOLATION_POLICY_NAME} ON {fq_table}",
        (
            f"CREATE POLICY {TENANT_ISOLATION_POLICY_NAME} ON {fq_table} "
            f"FOR ALL TO PUBLIC USING ({TENANT_POLICY_EXPR}) "
            f"WITH CHECK ({TENANT_POLICY_EXPR})"
        ),
        f"REVOKE ALL ON {fq_table} FROM PUBLIC",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON {fq_table} TO aegis_app",
    )


def enable_tenant_rls(table_name: str, *, schema: str = "app") -> None:
    """Apply FORCE RLS, tenant_isolation policy, and minimal DML grants in an Alembic migration."""
    for statement in build_enable_tenant_rls_statements(table_name, schema=schema):
        op.execute(statement)


def disable_tenant_rls(table_name: str, *, schema: str = "app") -> None:
    """Remove tenant_isolation policy and disable RLS during Alembic downgrade."""
    safe_schema = _validate_identifier(schema, kind="schema")
    safe_table = _validate_identifier(table_name, kind="table")
    fq_table = f"{safe_schema}.{safe_table}"
    op.execute(f"DROP POLICY IF EXISTS {TENANT_ISOLATION_POLICY_NAME} ON {fq_table}")
    op.execute(f"ALTER TABLE {fq_table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {fq_table} DISABLE ROW LEVEL SECURITY")
