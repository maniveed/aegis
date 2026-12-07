"""Create app.pii_vault and append-only app.audit_log tables with FORCE RLS.

Revision ID: 0005_pii_vault_and_audit_log
Revises: 0004_rag_chat_and_canaries
Create Date: 2026-12-07 00:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from aegis.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0005_pii_vault_and_audit_log"
down_revision: str | Sequence[str] | None = "0004_rag_chat_and_canaries"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES: tuple[str, ...] = ("pii_vault", "audit_log")


def upgrade() -> None:
    """Create RLS-forced app.pii_vault and append-only hash-chained app.audit_log."""
    op.create_table(
        "pii_vault",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "scope_type",
            sa.String(length=32),
            server_default="conversation",
            nullable=False,
        ),
        sa.Column("scope_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("document_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("kind", sa.String(length=64), nullable=False),
        sa.Column("token", sa.String(length=128), nullable=False),
        sa.Column("value_hash", sa.String(length=64), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("value_enc", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["app.conversations.tenant_id", "app.conversations.id"],
            name="fk_pii_vault_tenant_conversation",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_pii_vault_tenant_document",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_pii_vault_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "scope_type",
            "scope_id",
            "value_hash",
            "kind",
            name="uq_pii_vault_scope_value_hash",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "scope_type",
            "scope_id",
            "token",
            name="uq_pii_vault_scope_token",
        ),
        schema="app",
    )
    op.create_index(
        "ix_pii_vault_tenant_id",
        "pii_vault",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_pii_vault_tenant_scope",
        "pii_vault",
        ["tenant_id", "scope_type", "scope_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_pii_vault_expires_at",
        "pii_vault",
        ["expires_at"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.pii_vault OWNER TO aegis_migrator")

    op.create_table(
        "audit_log",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource", sa.String(length=255), nullable=False),
        sa.Column("trace_id", sa.String(length=64), nullable=True),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("hash", sa.String(length=64), nullable=False),
        sa.Column(
            "ts",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "seq", name="uq_audit_log_tenant_seq"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_audit_log_tenant_id"),
        schema="app",
    )
    op.create_index(
        "ix_audit_log_tenant_id",
        "audit_log",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_audit_log_tenant_ts",
        "audit_log",
        ["tenant_id", "ts"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.audit_log OWNER TO aegis_migrator")

    for table_name in NEW_TENANT_TABLES:
        enable_tenant_rls(table_name, schema="app")

    # Enforce append-only semantics on app.audit_log for runtime DB role.
    op.execute("REVOKE UPDATE, DELETE ON app.audit_log FROM aegis_app")


def downgrade() -> None:
    """Drop Phase 04 PII vault and audit log tables cleanly."""
    for table_name in reversed(NEW_TENANT_TABLES):
        disable_tenant_rls(table_name, schema="app")

    op.drop_index("ix_audit_log_tenant_ts", table_name="audit_log", schema="app")
    op.drop_index("ix_audit_log_tenant_id", table_name="audit_log", schema="app")
    op.drop_table("audit_log", schema="app")

    op.drop_index("ix_pii_vault_expires_at", table_name="pii_vault", schema="app")
    op.drop_index("ix_pii_vault_tenant_scope", table_name="pii_vault", schema="app")
    op.drop_index("ix_pii_vault_tenant_id", table_name="pii_vault", schema="app")
    op.drop_table("pii_vault", schema="app")
