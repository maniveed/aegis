"""PostgreSQL isolation roles, FORCE RLS, encrypted content tables, and lookup directory.

Revision ID: 0003_tenant_isolation_core
Revises: 0002_identity_tables
Create Date: 2026-12-06 00:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from aegis.core.config import get_settings
from aegis.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0003_tenant_isolation_core"
down_revision: str | Sequence[str] | None = "0002_identity_tables"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_SCOPED_TABLES: tuple[str, ...] = (
    "users",
    "api_keys",
    "tenant_keys",
    "documents",
    "chunks",
    "conversations",
)


def _ensure_roles_and_privileges() -> None:
    settings = get_settings()
    conn = op.get_bind()
    conn.execute(
        sa.text("SELECT set_config('aegis.bootstrap_app_pw', :pw, true)"),
        {"pw": settings.app_db_password.get_secret_value()},
    )
    conn.execute(
        sa.text("SELECT set_config('aegis.bootstrap_platform_pw', :pw, true)"),
        {"pw": settings.platform_db_password.get_secret_value()},
    )

    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_migrator') THEN
                CREATE ROLE aegis_migrator
                    LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;
            ELSE
                ALTER ROLE aegis_migrator
                    WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
            END IF;

            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app') THEN
                EXECUTE format(
                    'CREATE ROLE aegis_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
                    || 'NOBYPASSRLS NOREPLICATION PASSWORD %L',
                    current_setting('aegis.bootstrap_app_pw')
                );
            ELSE
                EXECUTE format(
                    'ALTER ROLE aegis_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
                    || 'NOBYPASSRLS NOREPLICATION PASSWORD %L',
                    current_setting('aegis.bootstrap_app_pw')
                );
            END IF;

            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_platform') THEN
                EXECUTE format(
                    'CREATE ROLE aegis_platform LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
                    || 'NOBYPASSRLS NOREPLICATION PASSWORD %L',
                    current_setting('aegis.bootstrap_platform_pw')
                );
            ELSE
                EXECUTE format(
                    'ALTER ROLE aegis_platform WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
                    || 'NOBYPASSRLS NOREPLICATION PASSWORD %L',
                    current_setting('aegis.bootstrap_platform_pw')
                );
            END IF;
        END
        $$;
        """
    )

    op.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    op.execute("ALTER SCHEMA platform OWNER TO aegis_migrator")
    op.execute("ALTER SCHEMA app OWNER TO aegis_migrator")
    op.execute("ALTER TABLE platform.tenants OWNER TO aegis_migrator")
    op.execute("ALTER TABLE app.users OWNER TO aegis_migrator")
    op.execute("ALTER TABLE app.api_keys OWNER TO aegis_migrator")


def upgrade() -> None:
    """Create isolation roles, platform directory functions, encrypted tables, and FORCE RLS."""
    _ensure_roles_and_privileges()

    # Non-secret API key prefix directory enabling pre-context tenant resolution without BYPASSRLS.
    op.create_table(
        "api_key_directory",
        sa.Column("prefix", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("prefix"),
        schema="platform",
    )
    op.create_index(
        "ix_platform_api_key_directory_tenant_id",
        "api_key_directory",
        ["tenant_id"],
        unique=False,
        schema="platform",
    )
    op.execute("ALTER TABLE platform.api_key_directory OWNER TO aegis_migrator")
    op.execute(
        """
        INSERT INTO platform.api_key_directory (prefix, tenant_id, created_at)
        SELECT prefix, tenant_id, created_at
        FROM app.api_keys
        ON CONFLICT (prefix) DO NOTHING
        """
    )

    # Upgrade app.api_keys.created_by_user_id FK to composite (tenant_id, id).
    op.execute(
        "ALTER TABLE app.api_keys DROP CONSTRAINT IF EXISTS api_keys_created_by_user_id_fkey"
    )
    op.execute(
        """
        ALTER TABLE app.api_keys
        ADD CONSTRAINT fk_api_keys_tenant_creator
        FOREIGN KEY (tenant_id, created_by_user_id)
        REFERENCES app.users (tenant_id, id)
        ON DELETE SET NULL (created_by_user_id)
        """
    )

    op.create_table(
        "tenant_keys",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("wrapped_dek", sa.LargeBinary(), nullable=False),
        sa.Column("kms_key_ref", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="active", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("shredded_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_tenant_keys_tenant_id"),
        sa.UniqueConstraint("tenant_id", "key_version", name="uq_tenant_keys_tenant_version"),
        schema="app",
    )
    op.create_index(
        "ix_tenant_keys_tenant_id",
        "tenant_keys",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.tenant_keys OWNER TO aegis_migrator")

    op.create_table(
        "documents",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("mime_type", sa.String(length=128), server_default="text/plain", nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("content_enc", sa.LargeBinary(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="ready", nullable=False),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_documents_tenant_id"),
        schema="app",
    )
    op.execute(
        """
        ALTER TABLE app.documents
        ADD CONSTRAINT fk_documents_tenant_creator
        FOREIGN KEY (tenant_id, created_by_user_id)
        REFERENCES app.users (tenant_id, id)
        ON DELETE SET NULL (created_by_user_id)
        """
    )
    op.create_index(
        "ix_documents_tenant_id",
        "documents",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.documents OWNER TO aegis_migrator")

    op.create_table(
        "chunks",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("document_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("text_enc", sa.LargeBinary(), nullable=False),
        sa.Column("token_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_chunks_tenant_document",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "document_id", "chunk_index", name="uq_chunks_doc_index"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_chunks_tenant_id"),
        schema="app",
    )
    op.create_index("ix_chunks_tenant_id", "chunks", ["tenant_id"], unique=False, schema="app")
    op.create_index(
        "ix_chunks_tenant_document_id",
        "chunks",
        ["tenant_id", "document_id"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.chunks OWNER TO aegis_migrator")

    op.create_table(
        "conversations",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("model_alias", sa.String(length=128), server_default="fast", nullable=False),
        sa.Column("status", sa.String(length=32), server_default="active", nullable=False),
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
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["app.users.tenant_id", "app.users.id"],
            name="fk_conversations_tenant_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_conversations_tenant_id"),
        schema="app",
    )
    op.create_index(
        "ix_conversations_tenant_id",
        "conversations",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_conversations_tenant_user_id",
        "conversations",
        ["tenant_id", "user_id"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.conversations OWNER TO aegis_migrator")

    # Apply FORCE ROW LEVEL SECURITY + tenant_isolation policy on every app.* table.
    for table_name in TENANT_SCOPED_TABLES:
        enable_tenant_rls(table_name, schema="app")

    # Keep platform.api_key_directory synced without granting platform DML to aegis_app.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_sync_api_key_directory()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                INSERT INTO platform.api_key_directory (prefix, tenant_id, created_at)
                VALUES (NEW.prefix, NEW.tenant_id, NEW.created_at)
                ON CONFLICT (prefix) DO UPDATE
                SET tenant_id = EXCLUDED.tenant_id;
                RETURN NEW;
            ELSIF TG_OP = 'DELETE' THEN
                DELETE FROM platform.api_key_directory WHERE prefix = OLD.prefix;
                RETURN OLD;
            END IF;
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute("ALTER FUNCTION platform.fn_sync_api_key_directory() OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON FUNCTION platform.fn_sync_api_key_directory() FROM PUBLIC")
    op.execute(
        """
        CREATE TRIGGER tr_sync_api_key_directory
        AFTER INSERT OR DELETE ON app.api_keys
        FOR EACH ROW EXECUTE FUNCTION platform.fn_sync_api_key_directory()
        """
    )

    # Pre-context auth lookup functions (non-secret fields only; RLS still guards app.*).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_lookup_tenant(p_tid text)
        RETURNS TABLE(tenant_id uuid, slug varchar, status varchar)
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
            SELECT t.id AS tenant_id, t.slug, t.status
            FROM platform.tenants AS t
            WHERE t.slug = p_tid
               OR (
                   p_tid ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                   AND t.id = p_tid::uuid
               )
            LIMIT 1;
        $$;
        """
    )
    op.execute("ALTER FUNCTION platform.fn_lookup_tenant(text) OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON FUNCTION platform.fn_lookup_tenant(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION platform.fn_lookup_tenant(text) TO aegis_app")

    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_lookup_api_key_tenant(p_prefix text)
        RETURNS TABLE(tenant_id uuid, slug varchar, status varchar)
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
            SELECT t.id AS tenant_id, t.slug, t.status
            FROM platform.api_key_directory AS d
            JOIN platform.tenants AS t ON t.id = d.tenant_id
            WHERE d.prefix = p_prefix
            LIMIT 1;
        $$;
        """
    )
    op.execute("ALTER FUNCTION platform.fn_lookup_api_key_tenant(text) OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON FUNCTION platform.fn_lookup_api_key_tenant(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION platform.fn_lookup_api_key_tenant(text) TO aegis_app")

    # Enforce strict schema privilege boundaries across roles.
    op.execute("REVOKE ALL ON SCHEMA platform FROM PUBLIC")
    op.execute("GRANT USAGE ON SCHEMA platform TO aegis_app, aegis_platform")
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA platform FROM PUBLIC, aegis_app")
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE "
        "ON platform.tenants, platform.api_key_directory TO aegis_platform"
    )
    op.execute("REVOKE ALL ON SCHEMA app FROM PUBLIC, aegis_platform")
    op.execute("GRANT USAGE ON SCHEMA app TO aegis_app")
    op.execute(
        "ALTER DEFAULT PRIVILEGES FOR ROLE aegis_migrator IN SCHEMA app "
        "REVOKE ALL ON TABLES FROM PUBLIC, aegis_platform"
    )


def downgrade() -> None:
    """Tear down Phase 02 RLS policies, encrypted tables, functions, and directory."""
    op.execute("DROP TRIGGER IF EXISTS tr_sync_api_key_directory ON app.api_keys")
    op.execute("DROP FUNCTION IF EXISTS platform.fn_sync_api_key_directory()")
    op.execute("DROP FUNCTION IF EXISTS platform.fn_lookup_api_key_tenant(text)")
    op.execute("DROP FUNCTION IF EXISTS platform.fn_lookup_tenant(text)")

    for table_name in TENANT_SCOPED_TABLES:
        disable_tenant_rls(table_name, schema="app")

    op.drop_index("ix_conversations_tenant_user_id", table_name="conversations", schema="app")
    op.drop_index("ix_conversations_tenant_id", table_name="conversations", schema="app")
    op.drop_table("conversations", schema="app")

    op.drop_index("ix_chunks_tenant_document_id", table_name="chunks", schema="app")
    op.drop_index("ix_chunks_tenant_id", table_name="chunks", schema="app")
    op.drop_table("chunks", schema="app")

    op.drop_index("ix_documents_tenant_id", table_name="documents", schema="app")
    op.drop_table("documents", schema="app")

    op.drop_index("ix_tenant_keys_tenant_id", table_name="tenant_keys", schema="app")
    op.drop_table("tenant_keys", schema="app")

    op.execute("ALTER TABLE app.api_keys DROP CONSTRAINT IF EXISTS fk_api_keys_tenant_creator")
    op.execute(
        """
        ALTER TABLE app.api_keys
        ADD CONSTRAINT api_keys_created_by_user_id_fkey
        FOREIGN KEY (created_by_user_id)
        REFERENCES app.users (id)
        ON DELETE SET NULL
        """
    )

    op.drop_index(
        "ix_platform_api_key_directory_tenant_id",
        table_name="api_key_directory",
        schema="platform",
    )
    op.drop_table("api_key_directory", schema="platform")
