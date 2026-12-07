"""Enable pgvector, add HNSW/FTS columns on chunks, and create messages/canaries/ingest_jobs.

Revision ID: 0004_rag_chat_and_canaries
Revises: 0003_tenant_isolation_core
Create Date: 2026-12-07 00:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects import postgresql

from aegis.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0004_rag_chat_and_canaries"
down_revision: str | Sequence[str] | None = "0003_tenant_isolation_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES: tuple[str, ...] = ("messages", "canaries", "ingest_jobs")


def upgrade() -> None:
    """Enable pgvector, extend documents/chunks, and add RLS-forced chat & RAG tables."""
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    op.add_column(
        "documents",
        sa.Column("filename", sa.String(length=255), nullable=True),
        schema="app",
    )
    op.add_column(
        "documents",
        sa.Column("source_enc", sa.LargeBinary(), nullable=True),
        schema="app",
    )

    op.add_column(
        "chunks",
        sa.Column("embedding", Vector(384), nullable=True),
        schema="app",
    )
    op.add_column(
        "chunks",
        sa.Column("tsv", postgresql.TSVECTOR(), nullable=True),
        schema="app",
    )
    op.add_column(
        "chunks",
        sa.Column("quarantined", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        schema="app",
    )
    op.execute(
        "CREATE INDEX ix_chunks_embedding_hnsw ON app.chunks "
        "USING hnsw (embedding vector_cosine_ops)"
    )
    op.execute("CREATE INDEX ix_chunks_tsv_gin ON app.chunks USING gin (tsv)")

    op.create_table(
        "messages",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("content_enc", sa.LargeBinary(), nullable=False),
        sa.Column("masked_content_enc", sa.LargeBinary(), nullable=True),
        sa.Column(
            "citations",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("provider", sa.String(length=64), nullable=True),
        sa.Column("model", sa.String(length=128), nullable=True),
        sa.Column("tokens_in", sa.Integer(), server_default="0", nullable=False),
        sa.Column("tokens_out", sa.Integer(), server_default="0", nullable=False),
        sa.Column("tokens_cached", sa.Integer(), server_default="0", nullable=False),
        sa.Column("estimated_usage", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("verdict_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("trace_id", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["app.conversations.tenant_id", "app.conversations.id"],
            name="fk_messages_tenant_conversation",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "conversation_id", "seq", name="uq_messages_conv_seq"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_messages_tenant_id"),
        schema="app",
    )
    op.create_index("ix_messages_tenant_id", "messages", ["tenant_id"], unique=False, schema="app")
    op.create_index(
        "ix_messages_tenant_conv_seq",
        "messages",
        ["tenant_id", "conversation_id", "seq"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.messages OWNER TO aegis_migrator")

    op.create_table(
        "canaries",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_enc", sa.LargeBinary(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("planted_in", sa.String(length=64), nullable=False),
        sa.Column("document_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_canaries_tenant_document",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_canaries_tenant_id"),
        sa.UniqueConstraint("token_hash", name="uq_canaries_token_hash"),
        schema="app",
    )
    op.create_index("ix_canaries_tenant_id", "canaries", ["tenant_id"], unique=False, schema="app")
    op.execute("ALTER TABLE app.canaries OWNER TO aegis_migrator")

    op.create_table(
        "ingest_jobs",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("document_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="queued", nullable=False),
        sa.Column("chunk_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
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
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_ingest_jobs_tenant_document",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_ingest_jobs_tenant_id"),
        schema="app",
    )
    op.create_index(
        "ix_ingest_jobs_tenant_id",
        "ingest_jobs",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_ingest_jobs_tenant_document_id",
        "ingest_jobs",
        ["tenant_id", "document_id"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.ingest_jobs OWNER TO aegis_migrator")

    for table_name in NEW_TENANT_TABLES:
        enable_tenant_rls(table_name, schema="app")


def downgrade() -> None:
    """Remove Phase 03 tables, HNSW/FTS columns, and pgvector extension cleanly."""
    for table_name in reversed(NEW_TENANT_TABLES):
        disable_tenant_rls(table_name, schema="app")

    op.drop_index("ix_ingest_jobs_tenant_document_id", table_name="ingest_jobs", schema="app")
    op.drop_index("ix_ingest_jobs_tenant_id", table_name="ingest_jobs", schema="app")
    op.drop_table("ingest_jobs", schema="app")

    op.drop_index("ix_canaries_tenant_id", table_name="canaries", schema="app")
    op.drop_table("canaries", schema="app")

    op.drop_index("ix_messages_tenant_conv_seq", table_name="messages", schema="app")
    op.drop_index("ix_messages_tenant_id", table_name="messages", schema="app")
    op.drop_table("messages", schema="app")

    op.execute("DROP INDEX IF EXISTS app.ix_chunks_tsv_gin")
    op.execute("DROP INDEX IF EXISTS app.ix_chunks_embedding_hnsw")
    op.drop_column("chunks", "quarantined", schema="app")
    op.drop_column("chunks", "tsv", schema="app")
    op.drop_column("chunks", "embedding", schema="app")

    op.drop_column("documents", "source_enc", schema="app")
    op.drop_column("documents", "filename", schema="app")
