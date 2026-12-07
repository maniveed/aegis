"""Add guardrail policies/events tables, chunk quarantine fields, and canary directory.

Revision ID: 0006_guardrails_and_canary_directory
Revises: 0005_pii_vault_and_audit_log
Create Date: 2026-12-07 00:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from aegis.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0006_guardrails_and_canary_directory"
down_revision: str | Sequence[str] | None = "0005_pii_vault_and_audit_log"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES: tuple[str, ...] = ("guardrail_policies", "guardrail_events")


def upgrade() -> None:
    """Extend chunks with quarantine metadata and add FORCE RLS guardrail tables."""
    op.add_column(
        "chunks",
        sa.Column("quarantine_reason", sa.String(length=255), nullable=True),
        schema="app",
    )
    op.add_column(
        "chunks",
        sa.Column("quarantined_at", sa.DateTime(timezone=True), nullable=True),
        schema="app",
    )
    op.add_column(
        "chunks",
        sa.Column("quarantine_layer", sa.String(length=32), nullable=True),
        schema="app",
    )

    op.create_table(
        "guardrail_policies",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("policy_yaml", sa.Text(), nullable=False),
        sa.Column("signature_hmac", sa.String(length=64), nullable=False),
        sa.Column("key_id", sa.String(length=64), server_default="v1", nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["app.users.tenant_id", "app.users.id"],
            name="fk_guardrail_policies_tenant_creator",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_guardrail_policies_tenant_id"),
        sa.UniqueConstraint("tenant_id", "version", name="uq_guardrail_policies_tenant_version"),
        schema="app",
    )
    op.create_index(
        "ix_guardrail_policies_tenant_id",
        "guardrail_policies",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_guardrail_policies_tenant_active",
        "guardrail_policies",
        ["tenant_id", "is_active"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.guardrail_policies OWNER TO aegis_migrator")

    op.create_table(
        "guardrail_events",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("document_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("chunk_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("layer", sa.String(length=16), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column(
            "reason_codes",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("classifier_score", sa.Float(), nullable=True),
        sa.Column("masked_excerpt", sa.String(length=255), nullable=True),
        sa.Column("policy_version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "chunk_id"],
            ["app.chunks.tenant_id", "app.chunks.id"],
            name="fk_guardrail_events_tenant_chunk",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["app.conversations.tenant_id", "app.conversations.id"],
            name="fk_guardrail_events_tenant_conversation",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_guardrail_events_tenant_document",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_guardrail_events_tenant_id"),
        schema="app",
    )
    op.create_index(
        "ix_guardrail_events_tenant_id",
        "guardrail_events",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_guardrail_events_tenant_created_at",
        "guardrail_events",
        ["tenant_id", "created_at"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_guardrail_events_tenant_layer",
        "guardrail_events",
        ["tenant_id", "layer"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.guardrail_events OWNER TO aegis_migrator")

    for table_name in NEW_TENANT_TABLES:
        enable_tenant_rls(table_name, schema="app")

    # Non-secret canary hash directory enabling L5 cross-tenant leak tripwire without BYPASSRLS.
    op.create_table(
        "canary_directory",
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("planted_in", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("token_hash"),
        schema="platform",
    )
    op.create_index(
        "ix_platform_canary_directory_tenant_id",
        "canary_directory",
        ["tenant_id"],
        unique=False,
        schema="platform",
    )
    op.execute("ALTER TABLE platform.canary_directory OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON TABLE platform.canary_directory FROM PUBLIC, aegis_app")
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE platform.canary_directory TO aegis_platform"
    )
    op.execute(
        """
        INSERT INTO platform.canary_directory (token_hash, tenant_id, planted_in, created_at)
        SELECT token_hash, tenant_id, planted_in, created_at
        FROM app.canaries
        ON CONFLICT (token_hash) DO NOTHING
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_sync_canary_directory()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                INSERT INTO platform.canary_directory (
                    token_hash, tenant_id, planted_in, created_at
                )
                VALUES (NEW.token_hash, NEW.tenant_id, NEW.planted_in, NEW.created_at)
                ON CONFLICT (token_hash) DO UPDATE
                SET tenant_id = EXCLUDED.tenant_id,
                    planted_in = EXCLUDED.planted_in;
                RETURN NEW;
            ELSIF TG_OP = 'DELETE' THEN
                DELETE FROM platform.canary_directory WHERE token_hash = OLD.token_hash;
                RETURN OLD;
            END IF;
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute("ALTER FUNCTION platform.fn_sync_canary_directory() OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON FUNCTION platform.fn_sync_canary_directory() FROM PUBLIC")
    op.execute(
        """
        CREATE TRIGGER tr_sync_canary_directory
        AFTER INSERT OR DELETE ON app.canaries
        FOR EACH ROW EXECUTE FUNCTION platform.fn_sync_canary_directory()
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_check_canary_hashes(p_hashes text[])
        RETURNS TABLE(token_hash varchar, is_foreign boolean, planted_in varchar)
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
            SELECT d.token_hash,
                   (
                       d.tenant_id
                       IS DISTINCT FROM NULLIF(current_setting('app.tenant_id', true), '')::uuid
                   ) AS is_foreign,
                   d.planted_in
            FROM platform.canary_directory AS d
            WHERE NULLIF(current_setting('app.tenant_id', true), '')::uuid IS NOT NULL
              AND d.token_hash = ANY(p_hashes);
        $$;
        """
    )
    op.execute("ALTER FUNCTION platform.fn_check_canary_hashes(text[]) OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON FUNCTION platform.fn_check_canary_hashes(text[]) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION platform.fn_check_canary_hashes(text[]) TO aegis_app")

    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_get_canary_hash_index()
        RETURNS TABLE(token_hash varchar, is_foreign boolean, planted_in varchar)
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
            SELECT d.token_hash,
                   (
                       d.tenant_id
                       IS DISTINCT FROM NULLIF(current_setting('app.tenant_id', true), '')::uuid
                   ) AS is_foreign,
                   d.planted_in
            FROM platform.canary_directory AS d
            WHERE NULLIF(current_setting('app.tenant_id', true), '')::uuid IS NOT NULL;
        $$;
        """
    )
    op.execute("ALTER FUNCTION platform.fn_get_canary_hash_index() OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON FUNCTION platform.fn_get_canary_hash_index() FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION platform.fn_get_canary_hash_index() TO aegis_app")


def downgrade() -> None:
    """Revert Phase 05 guardrail tables, chunk quarantine fields, and canary directory."""
    op.execute("DROP TRIGGER IF EXISTS tr_sync_canary_directory ON app.canaries")
    op.execute("DROP FUNCTION IF EXISTS platform.fn_get_canary_hash_index()")
    op.execute("DROP FUNCTION IF EXISTS platform.fn_check_canary_hashes(text[])")
    op.execute("DROP FUNCTION IF EXISTS platform.fn_sync_canary_directory()")
    op.drop_index(
        "ix_platform_canary_directory_tenant_id",
        table_name="canary_directory",
        schema="platform",
    )
    op.drop_table("canary_directory", schema="platform")

    for table_name in reversed(NEW_TENANT_TABLES):
        disable_tenant_rls(table_name, schema="app")

    op.drop_index(
        "ix_guardrail_events_tenant_layer",
        table_name="guardrail_events",
        schema="app",
    )
    op.drop_index(
        "ix_guardrail_events_tenant_created_at",
        table_name="guardrail_events",
        schema="app",
    )
    op.drop_index(
        "ix_guardrail_events_tenant_id",
        table_name="guardrail_events",
        schema="app",
    )
    op.drop_table("guardrail_events", schema="app")

    op.drop_index(
        "ix_guardrail_policies_tenant_active",
        table_name="guardrail_policies",
        schema="app",
    )
    op.drop_index(
        "ix_guardrail_policies_tenant_id",
        table_name="guardrail_policies",
        schema="app",
    )
    op.drop_table("guardrail_policies", schema="app")

    op.drop_column("chunks", "quarantine_layer", schema="app")
    op.drop_column("chunks", "quarantined_at", schema="app")
    op.drop_column("chunks", "quarantine_reason", schema="app")
