"""SQLAlchemy ORM models for AEGIS platform directory and tenant-isolated data."""

from datetime import date, datetime
from uuid import UUID, uuid4

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base shared by all AEGIS database models."""


_JSON_LIST_TYPE = JSON().with_variant(JSONB(), "postgresql")
_JSON_CITATIONS_TYPE = JSON().with_variant(JSONB(), "postgresql")
_JSON_OBJECT_TYPE = JSON().with_variant(JSONB(), "postgresql")


class Tenant(Base):
    """Platform-level tenant registry (managed only through platform/auth paths)."""

    __tablename__ = "tenants"
    __table_args__ = ({"schema": "platform"},)

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    slug: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    plan: Mapped[str] = mapped_column(String(32), nullable=False, default="standard")
    region: Mapped[str] = mapped_column(String(64), nullable=False, default="ap-south-1")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class ApiKeyDirectory(Base):
    """Non-secret prefix-to-tenant lookup index allowing pre-context auth without BYPASSRLS."""

    __tablename__ = "api_key_directory"
    __table_args__ = (
        Index("ix_platform_api_key_directory_tenant_id", "tenant_id"),
        {"schema": "platform"},
    )

    prefix: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class CanaryDirectory(Base):
    """Non-secret SHA-256 canary hash directory enabling L5 cross-tenant leak checks."""

    __tablename__ = "canary_directory"
    __table_args__ = (
        Index("ix_platform_canary_directory_tenant_id", "tenant_id"),
        {"schema": "platform"},
    )

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    planted_in: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class User(Base):
    """Tenant-scoped user provisioned JIT on OIDC login or via admin APIs."""

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("tenant_id", "idp_subject", name="uq_users_tenant_idp_subject"),
        UniqueConstraint("tenant_id", "id", name="uq_users_tenant_id"),
        Index("ix_users_tenant_id", "tenant_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    idp_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class ApiKey(Base):
    """Service and automation API key stored exclusively as salted/peppered HMAC hash."""

    __tablename__ = "api_keys"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["app.users.tenant_id", "app.users.id"],
            name="fk_api_keys_tenant_creator",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_api_keys_tenant_id"),
        Index("ix_api_keys_tenant_id", "tenant_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    prefix: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    secret_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="service")
    scopes: Mapped[list[str]] = mapped_column(_JSON_LIST_TYPE, nullable=False, default=list)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class TenantKey(Base):
    """Wrapped per-tenant data encryption key versions enabling key rotation and shredding."""

    __tablename__ = "tenant_keys"
    __table_args__ = (
        UniqueConstraint("tenant_id", "key_version", name="uq_tenant_keys_tenant_version"),
        UniqueConstraint("tenant_id", "id", name="uq_tenant_keys_tenant_id"),
        Index("ix_tenant_keys_tenant_id", "tenant_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    wrapped_dek: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kms_key_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    shredded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Document(Base):
    """Tenant-owned document whose body ciphertext is encrypted under tenant DEK + row AAD."""

    __tablename__ = "documents"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["app.users.tenant_id", "app.users.id"],
            name="fk_documents_tenant_creator",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_documents_tenant_id"),
        Index("ix_documents_tenant_id", "tenant_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mime_type: Mapped[str] = mapped_column(String(128), nullable=False, default="text/plain")
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    content_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    source_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ready")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class Chunk(Base):
    """Encrypted document chunk enforcing composite tenant FK to parent Document."""

    __tablename__ = "chunks"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_chunks_tenant_document",
            ondelete="CASCADE",
        ),
        UniqueConstraint("tenant_id", "document_id", "chunk_index", name="uq_chunks_doc_index"),
        UniqueConstraint("tenant_id", "id", name="uq_chunks_tenant_id"),
        Index("ix_chunks_tenant_id", "tenant_id"),
        Index("ix_chunks_tenant_document_id", "tenant_id", "document_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    document_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    text_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    token_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    embedding: Mapped[list[float] | None] = mapped_column(Vector(384), nullable=True)
    tsv: Mapped[str | None] = mapped_column(TSVECTOR(), nullable=True)
    quarantined: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    quarantine_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    quarantined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    quarantine_layer: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class Conversation(Base):
    """Tenant-owned conversation thread enforcing composite tenant FK to owning User."""

    __tablename__ = "conversations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["app.users.tenant_id", "app.users.id"],
            name="fk_conversations_tenant_user",
            ondelete="CASCADE",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_conversations_tenant_id"),
        Index("ix_conversations_tenant_id", "tenant_id"),
        Index("ix_conversations_tenant_user_id", "tenant_id", "user_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    user_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    model_alias: Mapped[str] = mapped_column(String(128), nullable=False, default="fast")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class Message(Base):
    """Encrypted conversation turn enforcing composite tenant FK to parent Conversation."""

    __tablename__ = "messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["app.conversations.tenant_id", "app.conversations.id"],
            name="fk_messages_tenant_conversation",
            ondelete="CASCADE",
        ),
        UniqueConstraint("tenant_id", "conversation_id", "seq", name="uq_messages_conv_seq"),
        UniqueConstraint("tenant_id", "id", name="uq_messages_tenant_id"),
        Index("ix_messages_tenant_id", "tenant_id"),
        Index("ix_messages_tenant_conv_seq", "tenant_id", "conversation_id", "seq"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    conversation_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    content_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    masked_content_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    citations: Mapped[list[dict[str, object]]] = mapped_column(
        _JSON_CITATIONS_TYPE,
        nullable=False,
        default=list,
    )
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tokens_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tokens_cached: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    estimated_usage: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verdict_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    trace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class Canary(Base):
    """Per-tenant hidden canary tripwire hashes planted in system prompts and documents."""

    __tablename__ = "canaries"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_canaries_tenant_document",
            ondelete="CASCADE",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_canaries_tenant_id"),
        UniqueConstraint("token_hash", name="uq_canaries_token_hash"),
        Index("ix_canaries_tenant_id", "tenant_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    token_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    planted_in: Mapped[str] = mapped_column(String(64), nullable=False)
    document_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class IngestJob(Base):
    """Tenant-scoped asynchronous document ingestion job status record."""

    __tablename__ = "ingest_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_ingest_jobs_tenant_document",
            ondelete="CASCADE",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_ingest_jobs_tenant_id"),
        Index("ix_ingest_jobs_tenant_id", "tenant_id"),
        Index("ix_ingest_jobs_tenant_document_id", "tenant_id", "document_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    document_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    chunk_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    traceparent: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class PiiVault(Base):
    """Encrypted reversible PII token vault scoped to a tenant conversation or document."""

    __tablename__ = "pii_vault"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["app.conversations.tenant_id", "app.conversations.id"],
            name="fk_pii_vault_tenant_conversation",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_pii_vault_tenant_document",
            ondelete="CASCADE",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_pii_vault_tenant_id"),
        UniqueConstraint(
            "tenant_id",
            "scope_type",
            "scope_id",
            "value_hash",
            "kind",
            name="uq_pii_vault_scope_value_hash",
        ),
        UniqueConstraint(
            "tenant_id",
            "scope_type",
            "scope_id",
            "token",
            name="uq_pii_vault_scope_token",
        ),
        Index("ix_pii_vault_tenant_id", "tenant_id"),
        Index("ix_pii_vault_tenant_scope", "tenant_id", "scope_type", "scope_id"),
        Index("ix_pii_vault_expires_at", "expires_at"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    scope_type: Mapped[str] = mapped_column(String(32), nullable=False, default="conversation")
    scope_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    conversation_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    document_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    token: Mapped[str] = mapped_column(String(128), nullable=False)
    value_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    value_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class AuditLog(Base):
    """Per-tenant append-only cryptographic hash chain recording security-sensitive events."""

    __tablename__ = "audit_log"
    __table_args__ = (
        UniqueConstraint("tenant_id", "seq", name="uq_audit_log_tenant_seq"),
        UniqueConstraint("tenant_id", "id", name="uq_audit_log_tenant_id"),
        Index("ix_audit_log_tenant_id", "tenant_id"),
        Index("ix_audit_log_tenant_ts", "tenant_id", "ts"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource: Mapped[str] = mapped_column(String(255), nullable=False)
    trace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash: Mapped[str] = mapped_column(String(64), nullable=False)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class GuardrailPolicy(Base):
    """Per-tenant versioned HMAC-signed YAML guardrail policy configuration."""

    __tablename__ = "guardrail_policies"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["app.users.tenant_id", "app.users.id"],
            name="fk_guardrail_policies_tenant_creator",
            ondelete="SET NULL",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_guardrail_policies_tenant_id"),
        UniqueConstraint("tenant_id", "version", name="uq_guardrail_policies_tenant_version"),
        Index("ix_guardrail_policies_tenant_id", "tenant_id"),
        Index("ix_guardrail_policies_tenant_active", "tenant_id", "is_active"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    signature_hmac: Mapped[str] = mapped_column(String(64), nullable=False)
    key_id: Mapped[str] = mapped_column(String(64), nullable=False, default="v1")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by_user_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class GuardrailEvent(Base):
    """Content-free / masked-excerpt guardrail audit event emitted across L0-L5."""

    __tablename__ = "guardrail_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "chunk_id"],
            ["app.chunks.tenant_id", "app.chunks.id"],
            name="fk_guardrail_events_tenant_chunk",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["app.conversations.tenant_id", "app.conversations.id"],
            name="fk_guardrail_events_tenant_conversation",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_guardrail_events_tenant_document",
            ondelete="CASCADE",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_guardrail_events_tenant_id"),
        Index("ix_guardrail_events_tenant_id", "tenant_id"),
        Index("ix_guardrail_events_tenant_created_at", "tenant_id", "created_at"),
        Index("ix_guardrail_events_tenant_layer", "tenant_id", "layer"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    conversation_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    document_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    chunk_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    layer: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    reason_codes: Mapped[list[str]] = mapped_column(_JSON_LIST_TYPE, nullable=False, default=list)
    classifier_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    masked_excerpt: Mapped[str | None] = mapped_column(String(255), nullable=True)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class PriceBook(Base):
    """Effective-dated integer micro-USD price book managed in platform schema."""

    __tablename__ = "price_book"
    __table_args__ = (
        Index(
            "ix_platform_price_book_lookup",
            "provider",
            "model",
            "feature",
            "effective_from",
        ),
        {"schema": "platform"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    feature: Mapped[str] = mapped_column(String(16), nullable=False)
    in_micros_per_1m: Mapped[int] = mapped_column(BigInteger, nullable=False)
    out_micros_per_1m: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    cached_micros_per_1m: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    effective_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    effective_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class InfraCostPool(Base):
    """Shared infrastructure cost pool allocated monthly across tenants."""

    __tablename__ = "infra_cost_pools"
    __table_args__ = (
        UniqueConstraint("period", "pool_name", name="uq_platform_infra_pool_period_name"),
        Index("ix_platform_infra_cost_pools_period", "period"),
        {"schema": "platform"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    period: Mapped[str] = mapped_column(String(7), nullable=False)
    pool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    pool_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    weight_requests: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    weight_cpu_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    weight_stored_mib: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    weight_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    allocated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class SharedCostAllocation(Base):
    """Per-tenant largest-remainder allocation row for a monthly shared infra pool."""

    __tablename__ = "shared_cost_allocations"
    __table_args__ = (
        UniqueConstraint("pool_id", "tenant_id", name="uq_platform_shared_alloc_pool_tenant"),
        Index("ix_platform_shared_alloc_period_tenant", "period", "tenant_id"),
        {"schema": "platform"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    pool_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.infra_cost_pools.id", ondelete="RESTRICT"),
        nullable=False,
    )
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    period: Mapped[str] = mapped_column(String(7), nullable=False)
    weight_value: Mapped[int] = mapped_column(BigInteger, nullable=False)
    allocated_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class CostDailyAggregate(Base):
    """Content-free daily aggregate per tenant, feature, provider, and model for Grafana/finance."""

    __tablename__ = "cost_daily_aggregates"
    __table_args__ = (
        Index("ix_platform_cost_daily_day_tenant", "day_utc", "tenant_id"),
        {"schema": "platform"},
    )

    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    day_utc: Mapped[date] = mapped_column(Date, primary_key=True)
    feature: Mapped[str] = mapped_column(String(16), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    model: Mapped[str] = mapped_column(String(128), primary_key=True)
    requests_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tokens_in: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tokens_out: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tokens_cached: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    cpu_ms: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    stored_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    direct_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    adjustment_micros: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    shared_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)


class CostAlert(Base):
    """Content-free budget, anomaly (z > 3), and provider reconciliation (>1%) alert record."""

    __tablename__ = "cost_alerts"
    __table_args__ = (
        Index("ix_platform_cost_alerts_period_kind", "period", "alert_kind"),
        Index("ix_platform_cost_alerts_tenant_created", "tenant_id", "created_at"),
        {"schema": "platform"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=True,
    )
    alert_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    period: Mapped[str] = mapped_column(String(7), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    metric_value: Mapped[int] = mapped_column(BigInteger, nullable=False)
    threshold_value: Mapped[int] = mapped_column(BigInteger, nullable=False)
    details_json: Mapped[dict[str, object]] = mapped_column(
        _JSON_OBJECT_TYPE,
        nullable=False,
        default=dict,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class UsageEvent(Base):
    """Transactional INSERT-only outbox metering chat, embed, and ingest usage under FORCE RLS."""

    __tablename__ = "usage_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_usage_events_tenant_id"),
        UniqueConstraint("tenant_id", "request_id", name="uq_usage_events_tenant_request_id"),
        Index("ix_usage_events_tenant_id", "tenant_id"),
        Index("ix_usage_events_tenant_occurred", "tenant_id", "occurred_at"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    feature: Mapped[str] = mapped_column(String(16), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    model_alias: Mapped[str] = mapped_column(String(32), nullable=False, default="fast")
    conversation_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    document_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    tokens_in: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tokens_out: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tokens_cached: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    requests_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    cpu_ms: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    stored_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    estimated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    traceparent: Mapped[str | None] = mapped_column(String(128), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class CostLedger(Base):
    """Append-only integer micro-USD financial ledger under FORCE RLS."""

    __tablename__ = "cost_ledger"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "usage_event_id"],
            ["app.usage_events.tenant_id", "app.usage_events.id"],
            name="fk_cost_ledger_tenant_usage_event",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "adjusts_ledger_id"],
            ["app.cost_ledger.tenant_id", "app.cost_ledger.id"],
            name="fk_cost_ledger_adjusts_self",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_cost_ledger_tenant_id"),
        Index("ix_cost_ledger_tenant_id", "tenant_id"),
        Index("ix_cost_ledger_tenant_period", "tenant_id", "period"),
        Index("ix_cost_ledger_tenant_posted", "tenant_id", "posted_at"),
        Index(
            "uq_cost_ledger_charge_event",
            "tenant_id",
            "usage_event_id",
            unique=True,
            postgresql_where=text("usage_event_id IS NOT NULL AND entry_kind = 'charge'"),
        ),
        Index(
            "uq_cost_ledger_shared_pool_period",
            "tenant_id",
            "period",
            "reason",
            unique=True,
            postgresql_where=text("entry_kind = 'shared_allocation' AND reason IS NOT NULL"),
        ),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    usage_event_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    adjusts_ledger_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    entry_kind: Mapped[str] = mapped_column(String(24), nullable=False)
    feature: Mapped[str] = mapped_column(String(16), nullable=False)
    period: Mapped[str] = mapped_column(String(7), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    price_book_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.price_book.id", ondelete="RESTRICT"),
        nullable=True,
    )
    amount_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="USD")
    reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
    posted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class TenantBudget(Base):
    """Per-tenant monthly micro-USD budget policy enforcing 80% alert and 100% block/degrade."""

    __tablename__ = "tenant_budgets"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_budgets_tenant"),
        UniqueConstraint("tenant_id", "id", name="uq_tenant_budgets_tenant_id"),
        Index("ix_tenant_budgets_tenant_id", "tenant_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    monthly_limit_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    alert_threshold_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=80)
    exceed_action: Mapped[str] = mapped_column(String(16), nullable=False, default="block")
    degrade_model_alias: Mapped[str] = mapped_column(String(32), nullable=False, default="fast")
    last_alert_period: Mapped[str | None] = mapped_column(String(7), nullable=True)
    last_exceeded_period: Mapped[str | None] = mapped_column(String(7), nullable=True)
    updated_by_user_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class MonthlyStatement(Base):
    """Immutable closed monthly billing statement with deterministic JSON and PDF checksums."""

    __tablename__ = "monthly_statements"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_monthly_statements_tenant_id"),
        UniqueConstraint("tenant_id", "period", name="uq_monthly_statements_tenant_period"),
        Index("ix_monthly_statements_tenant_id", "tenant_id"),
        Index("ix_monthly_statements_tenant_period", "tenant_id", "period"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    period: Mapped[str] = mapped_column(String(7), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="closed")
    direct_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    shared_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    adjustments_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    total_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    total_requests: Mapped[int] = mapped_column(BigInteger, nullable=False)
    total_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False)
    statement_json: Mapped[dict[str, object]] = mapped_column(_JSON_OBJECT_TYPE, nullable=False)
    statement_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    pdf_bytes: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    pdf_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    closed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class IdempotencyRecord(Base):
    """Tenant-scoped replay cache ensuring mutating Idempotency-Key calls never double-charge."""

    __tablename__ = "idempotency_records"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_idempotency_records_tenant_id"),
        UniqueConstraint(
            "tenant_id",
            "endpoint",
            "idempotency_key",
            name="uq_idempotency_records_key",
        ),
        Index("ix_idempotency_records_tenant_id", "tenant_id"),
        Index("ix_idempotency_records_expires_at", "expires_at"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    endpoint: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    response_json: Mapped[dict[str, object]] = mapped_column(_JSON_OBJECT_TYPE, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class TenantRateLimit(Base):
    """Per-tenant RPM, TPM, burst, WFQ weight, and LLM concurrency quotas."""

    __tablename__ = "tenant_rate_limits"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_rate_limits_tenant"),
        UniqueConstraint("tenant_id", "id", name="uq_tenant_rate_limits_tenant_id"),
        Index("ix_tenant_rate_limits_tenant_id", "tenant_id"),
        {"schema": "app"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("platform.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    rpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    tpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=200_000)
    burst_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=150)
    wfq_weight: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    concurrent_llm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=8)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class AuditMerkleAnchor(Base):
    """Append-only platform Merkle root anchor snapshots persisted to WORM storage."""

    __tablename__ = "audit_merkle_anchors"
    __table_args__ = (
        Index("ix_platform_audit_anchors_anchored_at", "anchored_at"),
        {"schema": "platform"},
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    merkle_root: Mapped[str] = mapped_column(String(64), nullable=False)
    leaf_count: Mapped[int] = mapped_column(Integer, nullable=False)
    heads_json: Mapped[dict[str, object]] = mapped_column(_JSON_OBJECT_TYPE, nullable=False)
    worm_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    worm_version_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    retention_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    anchored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
