"""Add Phase 08 idempotency_records, tenant_rate_limits (FORCE RLS), & audit_merkle_anchors.

Revision ID: 0009_hardening_audit_anchors
Revises: 0008_telemetry_traceparent
Create Date: 2026-12-08 00:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from aegis.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0009_hardening_audit_anchors"
down_revision: str | Sequence[str] | None = "0008_telemetry_traceparent"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES: tuple[str, ...] = (
    "idempotency_records",
    "tenant_rate_limits",
)


def upgrade() -> None:
    """Create append-only platform.audit_merkle_anchors and RLS-forced app hardening tables."""
    op.create_table(
        "audit_merkle_anchors",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("merkle_root", sa.String(length=64), nullable=False),
        sa.Column("leaf_count", sa.Integer(), nullable=False),
        sa.Column(
            "heads_json",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            nullable=False,
        ),
        sa.Column("worm_uri", sa.String(length=512), nullable=False),
        sa.Column("worm_version_id", sa.String(length=255), nullable=True),
        sa.Column("retention_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "anchored_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        schema="platform",
    )
    op.create_index(
        "ix_platform_audit_anchors_anchored_at",
        "audit_merkle_anchors",
        ["anchored_at"],
        unique=False,
        schema="platform",
    )
    op.execute("ALTER TABLE platform.audit_merkle_anchors OWNER TO aegis_migrator")
    op.execute("REVOKE UPDATE, DELETE ON platform.audit_merkle_anchors FROM PUBLIC, aegis_platform")
    op.execute("GRANT SELECT, INSERT ON platform.audit_merkle_anchors TO aegis_platform")

    op.create_table(
        "idempotency_records",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("endpoint", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column(
            "response_json",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_idempotency_records_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "endpoint",
            "idempotency_key",
            name="uq_idempotency_records_key",
        ),
        schema="app",
    )
    op.create_index(
        "ix_idempotency_records_tenant_id",
        "idempotency_records",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_idempotency_records_expires_at",
        "idempotency_records",
        ["expires_at"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.idempotency_records OWNER TO aegis_migrator")

    op.create_table(
        "tenant_rate_limits",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("rpm_limit", sa.Integer(), server_default="120", nullable=False),
        sa.Column("tpm_limit", sa.Integer(), server_default="200000", nullable=False),
        sa.Column("burst_pct", sa.Integer(), server_default="150", nullable=False),
        sa.Column("wfq_weight", sa.Integer(), server_default="100", nullable=False),
        sa.Column("concurrent_llm_limit", sa.Integer(), server_default="8", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_rate_limits_tenant"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_tenant_rate_limits_tenant_id"),
        schema="app",
    )
    op.create_index(
        "ix_tenant_rate_limits_tenant_id",
        "tenant_rate_limits",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.tenant_rate_limits OWNER TO aegis_migrator")

    for table_name in NEW_TENANT_TABLES:
        enable_tenant_rls(table_name, schema="app")


def downgrade() -> None:
    """Drop Phase 08 hardening tables cleanly."""
    for table_name in reversed(NEW_TENANT_TABLES):
        disable_tenant_rls(table_name, schema="app")

    op.drop_index(
        "ix_tenant_rate_limits_tenant_id",
        table_name="tenant_rate_limits",
        schema="app",
    )
    op.drop_table("tenant_rate_limits", schema="app")

    op.drop_index(
        "ix_idempotency_records_expires_at",
        table_name="idempotency_records",
        schema="app",
    )
    op.drop_index(
        "ix_idempotency_records_tenant_id",
        table_name="idempotency_records",
        schema="app",
    )
    op.drop_table("idempotency_records", schema="app")

    op.drop_index(
        "ix_platform_audit_anchors_anchored_at",
        table_name="audit_merkle_anchors",
        schema="platform",
    )
    op.drop_table("audit_merkle_anchors", schema="platform")
