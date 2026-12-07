"""Tenant-scoped repositories that derive tenant_id strictly from TenantContext."""

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.crypto import (
    DecryptionError,
    KeyProvider,
    decrypt_column,
    encrypt_column,
    generate_dek,
)
from aegis.core.tenancy import require_tenant_id
from aegis.db.models import (
    ApiKey,
    Canary,
    Chunk,
    Conversation,
    Document,
    IngestJob,
    Message,
    TenantKey,
)
from aegis.llm.embeddings import deterministic_embed
from aegis.rag.canaries import generate_canary_token, hash_canary_token


class TenantKeyRepository:
    """Repository for per-tenant wrapped DEKs, key rotation, and crypto-shredding."""

    @staticmethod
    async def get_active_key(session: AsyncSession) -> TenantKey | None:
        """Return the latest active TenantKey record for the current TenantContext."""
        tenant_id = require_tenant_id()
        stmt = (
            select(TenantKey)
            .where(TenantKey.tenant_id == tenant_id, TenantKey.status == "active")
            .order_by(TenantKey.key_version.desc())
            .limit(1)
        )
        return (await session.execute(stmt)).scalar_one_or_none()

    @staticmethod
    async def get_or_create_active_dek(
        session: AsyncSession,
        key_provider: KeyProvider,
    ) -> tuple[int, bytes]:
        """Load active tenant DEK or atomically create version 1 if none exist yet."""
        tenant_id = require_tenant_id()
        existing = await TenantKeyRepository.get_active_key(session)
        if existing is not None:
            raw_dek = await key_provider.unwrap_dek(
                tenant_id=tenant_id,
                wrapped_dek=existing.wrapped_dek,
                kms_key_ref=existing.kms_key_ref,
            )
            return existing.key_version, raw_dek

        shredded_check = (
            await session.execute(
                select(TenantKey.id)
                .where(TenantKey.tenant_id == tenant_id, TenantKey.status == "shredded")
                .limit(1)
            )
        ).scalar_one_or_none()
        if shredded_check is not None:
            raise DecryptionError("Tenant keys have been crypto-shredded.")

        raw_dek = generate_dek()
        wrapped = await key_provider.wrap_dek(tenant_id=tenant_id, raw_dek=raw_dek)
        insert_stmt = (
            pg_insert(TenantKey)
            .values(
                id=uuid4(),
                tenant_id=tenant_id,
                key_version=1,
                wrapped_dek=wrapped.wrapped_dek,
                kms_key_ref=wrapped.kms_key_ref,
                status="active",
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "key_version"])
        )
        await session.execute(insert_stmt)
        await session.flush()

        winning = await TenantKeyRepository.get_active_key(session)
        if winning is None:
            raise DecryptionError("Active tenant key could not be initialized.")
        resolved_dek = await key_provider.unwrap_dek(
            tenant_id=tenant_id,
            wrapped_dek=winning.wrapped_dek,
            kms_key_ref=winning.kms_key_ref,
        )
        return winning.key_version, resolved_dek

    @staticmethod
    async def get_dek_for_version(
        session: AsyncSession,
        key_provider: KeyProvider,
        key_version: int,
    ) -> bytes:
        """Unwrap the tenant DEK for a specific version, failing closed if shredded/absent."""
        tenant_id = require_tenant_id()
        stmt = select(TenantKey).where(
            TenantKey.tenant_id == tenant_id,
            TenantKey.key_version == key_version,
        )
        record = (await session.execute(stmt)).scalar_one_or_none()
        if record is None or record.status == "shredded" or not record.wrapped_dek:
            raise DecryptionError("Tenant DEK missing or shredded.")
        return await key_provider.unwrap_dek(
            tenant_id=tenant_id,
            wrapped_dek=record.wrapped_dek,
            kms_key_ref=record.kms_key_ref,
        )

    @staticmethod
    async def rotate_dek(
        session: AsyncSession,
        key_provider: KeyProvider,
    ) -> TenantKey:
        """Rotate the tenant's active DEK to a monotonic higher key_version."""
        tenant_id = require_tenant_id()
        locked_rows = (
            (
                await session.execute(
                    select(TenantKey)
                    .where(TenantKey.tenant_id == tenant_id)
                    .order_by(TenantKey.key_version.desc())
                    .with_for_update()
                )
            )
            .scalars()
            .all()
        )
        if any(row.status == "shredded" for row in locked_rows):
            raise DecryptionError("Cannot rotate keys for a crypto-shredded tenant.")

        now = datetime.now(UTC)
        max_version = max((row.key_version for row in locked_rows), default=0)
        for row in locked_rows:
            if row.status == "active":
                row.status = "rotated"
                row.rotated_at = now

        wrapped = await key_provider.wrap_dek(tenant_id=tenant_id, raw_dek=generate_dek())
        new_key = TenantKey(
            id=uuid4(),
            tenant_id=tenant_id,
            key_version=max_version + 1,
            wrapped_dek=wrapped.wrapped_dek,
            kms_key_ref=wrapped.kms_key_ref,
            status="active",
        )
        session.add(new_key)
        await session.flush()
        return new_key

    @staticmethod
    async def crypto_shred(session: AsyncSession) -> int:
        """Destroy wrapped DEKs and wipe search vectors/staging bytes for the current tenant."""
        tenant_id = require_tenant_id()
        now = datetime.now(UTC)
        rows = (
            (
                await session.execute(
                    select(TenantKey).where(TenantKey.tenant_id == tenant_id).with_for_update()
                )
            )
            .scalars()
            .all()
        )
        await session.execute(
            update(Chunk).where(Chunk.tenant_id == tenant_id).values(embedding=None, tsv=None)
        )
        await session.execute(
            update(Document).where(Document.tenant_id == tenant_id).values(source_enc=None)
        )
        if not rows:
            await session.flush()
            return 0
        await session.execute(
            update(TenantKey)
            .where(TenantKey.tenant_id == tenant_id)
            .values(
                wrapped_dek=b"",
                status="shredded",
                shredded_at=now,
            )
        )
        await session.flush()
        return len(rows)


class DocumentRepository:
    """Repository for encrypted tenant documents, indexed chunks, and staged uploads."""

    @staticmethod
    async def find_by_sha256(
        session: AsyncSession,
        content_sha256: str,
    ) -> Document | None:
        """Look up an existing ready or pending document with identical SHA-256 in TenantContext."""
        tenant_id = require_tenant_id()
        stmt = (
            select(Document)
            .where(
                Document.tenant_id == tenant_id,
                Document.content_sha256 == content_sha256,
                Document.status != "failed",
            )
            .order_by(Document.created_at.desc())
            .limit(1)
        )
        return (await session.execute(stmt)).scalar_one_or_none()

    @staticmethod
    async def _insert_indexed_chunks(
        session: AsyncSession,
        *,
        doc_id: UUID,
        key_version: int,
        raw_dek: bytes,
        chunk_texts: Sequence[str],
        embeddings: Sequence[list[float]],
    ) -> list[Chunk]:
        tenant_id = require_tenant_id()
        chunk_rows: list[Chunk] = []
        for idx, (chunk_text, vector) in enumerate(zip(chunk_texts, embeddings, strict=True)):
            chunk_id = uuid4()
            text_enc = encrypt_column(
                raw_dek=raw_dek,
                plaintext=chunk_text.encode("utf-8"),
                tenant_id=tenant_id,
                table="chunks",
                column="text_enc",
                row_id=chunk_id,
            )
            chunk = Chunk(
                id=chunk_id,
                tenant_id=tenant_id,
                document_id=doc_id,
                chunk_index=idx,
                key_version=key_version,
                text_enc=text_enc,
                token_count=len(chunk_text.split()),
                embedding=list(vector),
                # Postgres SQL expression evaluates to tsvector column value atomically on flush.
                tsv=cast(str, func.to_tsvector("english", chunk_text)),
                quarantined=False,
            )
            session.add(chunk)
            chunk_rows.append(chunk)
        await session.flush()
        return chunk_rows

    @staticmethod
    async def create_document(
        session: AsyncSession,
        key_provider: KeyProvider,
        *,
        created_by_user_id: UUID | None,
        title: str,
        content: str,
        mime_type: str = "text/plain",
        filename: str | None = None,
        chunks: Sequence[str] | None = None,
        embeddings: Sequence[list[float]] | None = None,
    ) -> tuple[Document, list[Chunk]]:
        """Encrypt document content and indexed chunks under active tenant DEK and persist."""
        tenant_id = require_tenant_id()
        key_version, raw_dek = await TenantKeyRepository.get_or_create_active_dek(
            session,
            key_provider,
        )

        doc_id = uuid4()
        plaintext_bytes = content.encode("utf-8")
        content_enc = encrypt_column(
            raw_dek=raw_dek,
            plaintext=plaintext_bytes,
            tenant_id=tenant_id,
            table="documents",
            column="content_enc",
            row_id=doc_id,
        )
        content_sha256 = hashlib.sha256(plaintext_bytes).hexdigest()

        doc = Document(
            id=doc_id,
            tenant_id=tenant_id,
            created_by_user_id=created_by_user_id,
            title=title.strip(),
            filename=filename,
            mime_type=mime_type.strip(),
            key_version=key_version,
            content_enc=content_enc,
            content_sha256=content_sha256,
            status="ready",
        )
        session.add(doc)
        await session.flush()

        chunk_texts = (
            list(chunks)
            if chunks is not None
            else ([line for line in content.splitlines() if line.strip()] or [content])
        )
        resolved_embeddings = (
            list(embeddings) if embeddings is not None else deterministic_embed(chunk_texts)
        )
        chunk_rows = await DocumentRepository._insert_indexed_chunks(
            session,
            doc_id=doc_id,
            key_version=key_version,
            raw_dek=raw_dek,
            chunk_texts=chunk_texts,
            embeddings=resolved_embeddings,
        )
        return doc, chunk_rows

    @staticmethod
    async def create_pending_upload(
        session: AsyncSession,
        key_provider: KeyProvider,
        *,
        created_by_user_id: UUID | None,
        title: str,
        filename: str,
        mime_type: str,
        raw_bytes: bytes,
        content_sha256: str,
    ) -> Document:
        """Persist encrypted staging bytes so Celery broker only carries opaque IDs."""
        tenant_id = require_tenant_id()
        key_version, raw_dek = await TenantKeyRepository.get_or_create_active_dek(
            session,
            key_provider,
        )

        doc_id = uuid4()
        placeholder_enc = encrypt_column(
            raw_dek=raw_dek,
            plaintext=b"",
            tenant_id=tenant_id,
            table="documents",
            column="content_enc",
            row_id=doc_id,
        )
        source_enc = encrypt_column(
            raw_dek=raw_dek,
            plaintext=raw_bytes,
            tenant_id=tenant_id,
            table="documents",
            column="source_enc",
            row_id=doc_id,
        )
        doc = Document(
            id=doc_id,
            tenant_id=tenant_id,
            created_by_user_id=created_by_user_id,
            title=title.strip(),
            filename=filename,
            mime_type=mime_type,
            key_version=key_version,
            content_enc=placeholder_enc,
            source_enc=source_enc,
            content_sha256=content_sha256,
            status="pending",
        )
        session.add(doc)
        await session.flush()
        return doc

    @staticmethod
    async def complete_ingestion(
        session: AsyncSession,
        key_provider: KeyProvider,
        *,
        document_id: UUID,
        parsed_text: str,
        chunk_texts: Sequence[str],
        embeddings: Sequence[list[float]],
    ) -> list[Chunk]:
        """Store encrypted extracted body and indexed chunks, clearing staged upload bytes."""
        tenant_id = require_tenant_id()
        doc = await DocumentRepository.get_document(session, document_id)
        if doc is None:
            raise DecryptionError("Document disappeared prior to ingestion completion.")

        key_version, raw_dek = await TenantKeyRepository.get_or_create_active_dek(
            session,
            key_provider,
        )
        content_enc = encrypt_column(
            raw_dek=raw_dek,
            plaintext=parsed_text.encode("utf-8"),
            tenant_id=tenant_id,
            table="documents",
            column="content_enc",
            row_id=doc.id,
        )
        await session.execute(
            delete(Chunk).where(Chunk.tenant_id == tenant_id, Chunk.document_id == doc.id)
        )
        doc.key_version = key_version
        doc.content_enc = content_enc
        doc.source_enc = None
        doc.status = "ready"
        await session.flush()

        return await DocumentRepository._insert_indexed_chunks(
            session,
            doc_id=doc.id,
            key_version=key_version,
            raw_dek=raw_dek,
            chunk_texts=chunk_texts,
            embeddings=embeddings,
        )

    @staticmethod
    async def list_documents(
        session: AsyncSession,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Document]:
        """List non-secret document metadata for the current TenantContext."""
        tenant_id = require_tenant_id()
        stmt = (
            select(Document)
            .where(Document.tenant_id == tenant_id)
            .order_by(Document.created_at.desc(), Document.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return list((await session.execute(stmt)).scalars().all())

    @staticmethod
    async def get_document(
        session: AsyncSession,
        document_id: UUID,
    ) -> Document | None:
        """Fetch a document row by ID scoped to TenantContext, returning None if absent."""
        tenant_id = require_tenant_id()
        stmt = select(Document).where(
            Document.id == document_id,
            Document.tenant_id == tenant_id,
        )
        return (await session.execute(stmt)).scalar_one_or_none()

    @staticmethod
    async def get_document_with_chunks(
        session: AsyncSession,
        key_provider: KeyProvider,
        document_id: UUID,
    ) -> tuple[Document, str, list[tuple[Chunk, str]]] | None:
        """Fetch and decrypt a document and its ordered chunks using per-version DEKs."""
        tenant_id = require_tenant_id()
        doc = await DocumentRepository.get_document(session, document_id)
        if doc is None:
            return None

        dek_cache: dict[int, bytes] = {}
        doc_dek = await TenantKeyRepository.get_dek_for_version(
            session,
            key_provider,
            doc.key_version,
        )
        dek_cache[doc.key_version] = doc_dek
        plaintext = decrypt_column(
            raw_dek=doc_dek,
            ciphertext=doc.content_enc,
            tenant_id=tenant_id,
            table="documents",
            column="content_enc",
            row_id=doc.id,
        ).decode("utf-8")

        chunk_stmt = (
            select(Chunk)
            .where(Chunk.tenant_id == tenant_id, Chunk.document_id == doc.id)
            .order_by(Chunk.chunk_index.asc())
        )
        chunks = list((await session.execute(chunk_stmt)).scalars().all())
        decrypted_chunks: list[tuple[Chunk, str]] = []
        for chunk in chunks:
            chunk_dek = dek_cache.get(chunk.key_version)
            if chunk_dek is None:
                chunk_dek = await TenantKeyRepository.get_dek_for_version(
                    session,
                    key_provider,
                    chunk.key_version,
                )
                dek_cache[chunk.key_version] = chunk_dek
            chunk_text = decrypt_column(
                raw_dek=chunk_dek,
                ciphertext=chunk.text_enc,
                tenant_id=tenant_id,
                table="chunks",
                column="text_enc",
                row_id=chunk.id,
            ).decode("utf-8")
            decrypted_chunks.append((chunk, chunk_text))

        return doc, plaintext, decrypted_chunks

    @staticmethod
    async def delete_document(session: AsyncSession, document_id: UUID) -> bool:
        """Delete a tenant-owned document (cascading its chunks), returning False if absent."""
        doc = await DocumentRepository.get_document(session, document_id)
        if doc is None:
            return False
        await session.delete(doc)
        await session.flush()
        return True


class IngestJobRepository:
    """Repository for tracking asynchronous Celery document ingestion jobs."""

    @staticmethod
    async def create_job(session: AsyncSession, *, document_id: UUID) -> IngestJob:
        """Create a queued ingestion job record bound to the current TenantContext."""
        tenant_id = require_tenant_id()
        job = IngestJob(
            id=uuid4(),
            tenant_id=tenant_id,
            document_id=document_id,
            status="queued",
            chunk_count=0,
        )
        session.add(job)
        await session.flush()
        return job

    @staticmethod
    async def get_latest_for_document(
        session: AsyncSession,
        document_id: UUID,
    ) -> IngestJob | None:
        """Return latest ingestion job for a tenant document, or None if missing."""
        tenant_id = require_tenant_id()
        stmt = (
            select(IngestJob)
            .where(
                IngestJob.tenant_id == tenant_id,
                IngestJob.document_id == document_id,
            )
            .order_by(IngestJob.created_at.desc())
            .limit(1)
        )
        return (await session.execute(stmt)).scalar_one_or_none()

    @staticmethod
    async def mark_processing(session: AsyncSession, job_id: UUID) -> None:
        """Transition a queued ingestion job to processing inside TenantContext."""
        tenant_id = require_tenant_id()
        await session.execute(
            update(IngestJob)
            .where(IngestJob.id == job_id, IngestJob.tenant_id == tenant_id)
            .values(status="processing", updated_at=datetime.now(UTC))
        )
        await session.flush()

    @staticmethod
    async def mark_completed(
        session: AsyncSession,
        job_id: UUID,
        *,
        chunk_count: int,
    ) -> None:
        """Mark ingestion job completed cleanly."""
        tenant_id = require_tenant_id()
        await session.execute(
            update(IngestJob)
            .where(IngestJob.id == job_id, IngestJob.tenant_id == tenant_id)
            .values(
                status="completed",
                chunk_count=chunk_count,
                error_code=None,
                updated_at=datetime.now(UTC),
            )
        )
        await session.flush()

    @staticmethod
    async def mark_failed(
        session: AsyncSession,
        *,
        job_id: UUID,
        document_id: UUID,
        error_code: str,
    ) -> None:
        """Mark both ingestion job and parent document failed cleanly without text leaks."""
        tenant_id = require_tenant_id()
        now = datetime.now(UTC)
        await session.execute(
            update(IngestJob)
            .where(IngestJob.id == job_id, IngestJob.tenant_id == tenant_id)
            .values(status="failed", error_code=error_code[:64], updated_at=now)
        )
        await session.execute(
            update(Document)
            .where(Document.id == document_id, Document.tenant_id == tenant_id)
            .values(status="failed", source_enc=None, updated_at=now)
        )
        await session.flush()


class CanaryRepository:
    """Repository managing per-tenant hidden canary tripwires for prompt/document leaks."""

    @staticmethod
    async def get_or_create_prompt_canary(
        session: AsyncSession,
        key_provider: KeyProvider,
    ) -> str:
        """Load or generate the tenant's encrypted system-prompt canary token."""
        tenant_id = require_tenant_id()
        stmt = (
            select(Canary)
            .where(
                Canary.tenant_id == tenant_id,
                Canary.planted_in == "system_prompt",
                Canary.document_id.is_(None),
            )
            .order_by(Canary.created_at.asc())
            .limit(1)
        )
        existing = (await session.execute(stmt)).scalar_one_or_none()
        if existing is not None:
            dek = await TenantKeyRepository.get_dek_for_version(
                session,
                key_provider,
                existing.key_version,
            )
            return decrypt_column(
                raw_dek=dek,
                ciphertext=existing.token_enc,
                tenant_id=tenant_id,
                table="canaries",
                column="token_enc",
                row_id=existing.id,
            ).decode("utf-8")

        key_version, raw_dek = await TenantKeyRepository.get_or_create_active_dek(
            session,
            key_provider,
        )
        token = generate_canary_token()
        canary_id = uuid4()
        token_enc = encrypt_column(
            raw_dek=raw_dek,
            plaintext=token.encode("utf-8"),
            tenant_id=tenant_id,
            table="canaries",
            column="token_enc",
            row_id=canary_id,
        )
        canary = Canary(
            id=canary_id,
            tenant_id=tenant_id,
            token_hash=hash_canary_token(token),
            token_enc=token_enc,
            key_version=key_version,
            planted_in="system_prompt",
            document_id=None,
        )
        session.add(canary)
        await session.flush()
        return token

    @staticmethod
    async def plant_document_canary(
        session: AsyncSession,
        key_provider: KeyProvider,
        *,
        document_id: UUID,
        token: str | None = None,
    ) -> tuple[Canary, str]:
        """Record a hidden document-level canary hash + encrypted token for TenantContext."""
        tenant_id = require_tenant_id()
        key_version, raw_dek = await TenantKeyRepository.get_or_create_active_dek(
            session,
            key_provider,
        )
        resolved_token = token or generate_canary_token()
        canary_id = uuid4()
        token_enc = encrypt_column(
            raw_dek=raw_dek,
            plaintext=resolved_token.encode("utf-8"),
            tenant_id=tenant_id,
            table="canaries",
            column="token_enc",
            row_id=canary_id,
        )
        record = Canary(
            id=canary_id,
            tenant_id=tenant_id,
            token_hash=hash_canary_token(resolved_token),
            token_enc=token_enc,
            key_version=key_version,
            planted_in="document",
            document_id=document_id,
        )
        session.add(record)
        await session.flush()
        return record, resolved_token


class ConversationRepository:
    """Repository for tenant-isolated conversation threads."""

    @staticmethod
    async def create_conversation(
        session: AsyncSession,
        *,
        user_id: UUID,
        title: str,
        model_alias: str = "fast",
    ) -> Conversation:
        """Persist a new conversation owned by user_id within the current TenantContext."""
        tenant_id = require_tenant_id()
        conv = Conversation(
            id=uuid4(),
            tenant_id=tenant_id,
            user_id=user_id,
            title=title.strip(),
            model_alias=model_alias.strip(),
            status="active",
        )
        session.add(conv)
        await session.flush()
        return conv

    @staticmethod
    async def list_conversations(
        session: AsyncSession,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Conversation]:
        """List conversations belonging to the current TenantContext."""
        tenant_id = require_tenant_id()
        stmt = (
            select(Conversation)
            .where(Conversation.tenant_id == tenant_id)
            .order_by(Conversation.created_at.desc(), Conversation.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return list((await session.execute(stmt)).scalars().all())

    @staticmethod
    async def get_conversation(
        session: AsyncSession,
        conversation_id: UUID,
    ) -> Conversation | None:
        """Return a single conversation in the current TenantContext, or None if missing."""
        tenant_id = require_tenant_id()
        stmt = select(Conversation).where(
            Conversation.id == conversation_id,
            Conversation.tenant_id == tenant_id,
        )
        return (await session.execute(stmt)).scalar_one_or_none()


class MessageRepository:
    """Repository for encrypted per-turn conversation messages under FORCE RLS."""

    @staticmethod
    async def list_messages_decrypted(
        session: AsyncSession,
        key_provider: KeyProvider,
        *,
        conversation_id: UUID,
        limit: int = 50,
    ) -> list[tuple[Message, str]]:
        """Load and decrypt ordered messages for a tenant conversation."""
        tenant_id = require_tenant_id()
        stmt = (
            select(Message)
            .where(
                Message.tenant_id == tenant_id,
                Message.conversation_id == conversation_id,
            )
            .order_by(Message.seq.asc())
            .limit(limit)
        )
        rows = list((await session.execute(stmt)).scalars().all())
        dek_cache: dict[int, bytes] = {}
        decrypted: list[tuple[Message, str]] = []
        for msg in rows:
            dek = dek_cache.get(msg.key_version)
            if dek is None:
                dek = await TenantKeyRepository.get_dek_for_version(
                    session,
                    key_provider,
                    msg.key_version,
                )
                dek_cache[msg.key_version] = dek
            text = decrypt_column(
                raw_dek=dek,
                ciphertext=msg.content_enc,
                tenant_id=tenant_id,
                table="messages",
                column="content_enc",
                row_id=msg.id,
            ).decode("utf-8")
            decrypted.append((msg, text))
        return decrypted

    @staticmethod
    async def append_turn(
        session: AsyncSession,
        key_provider: KeyProvider,
        *,
        conversation_id: UUID,
        role: str,
        content: str,
        citations: Sequence[dict[str, object]] = (),
        provider: str | None = None,
        model: str | None = None,
        tokens_in: int = 0,
        tokens_out: int = 0,
        tokens_cached: int = 0,
        estimated_usage: bool = False,
        trace_id: str | None = None,
    ) -> Message:
        """Append an encrypted turn in monotonic conversation seq order."""
        tenant_id = require_tenant_id()
        await session.execute(
            select(Conversation.id)
            .where(Conversation.id == conversation_id, Conversation.tenant_id == tenant_id)
            .with_for_update()
        )
        max_seq = int(
            (
                await session.execute(
                    select(func.coalesce(func.max(Message.seq), 0)).where(
                        Message.tenant_id == tenant_id,
                        Message.conversation_id == conversation_id,
                    )
                )
            ).scalar_one()
        )

        key_version, raw_dek = await TenantKeyRepository.get_or_create_active_dek(
            session,
            key_provider,
        )
        msg_id = uuid4()
        content_enc = encrypt_column(
            raw_dek=raw_dek,
            plaintext=content.encode("utf-8"),
            tenant_id=tenant_id,
            table="messages",
            column="content_enc",
            row_id=msg_id,
        )
        record = Message(
            id=msg_id,
            tenant_id=tenant_id,
            conversation_id=conversation_id,
            seq=max_seq + 1,
            role=role,
            key_version=key_version,
            content_enc=content_enc,
            citations=list(citations),
            provider=provider,
            model=model,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            tokens_cached=tokens_cached,
            estimated_usage=estimated_usage,
            trace_id=trace_id,
        )
        session.add(record)
        await session.flush()
        return record


class ApiKeyRepository:
    """Repository for tenant-scoped API key creation, listing, and revocation."""

    @staticmethod
    async def create_key(
        session: AsyncSession,
        *,
        created_by_user_id: UUID | None,
        name: str,
        prefix: str,
        secret_hash: str,
        role: str,
        scopes: list[str],
        expires_at: datetime | None,
    ) -> ApiKey:
        """Persist a new API key in the current TenantContext."""
        tenant_id = require_tenant_id()
        record = ApiKey(
            id=uuid4(),
            tenant_id=tenant_id,
            created_by_user_id=created_by_user_id,
            name=name,
            prefix=prefix,
            secret_hash=secret_hash,
            role=role,
            scopes=scopes,
            expires_at=expires_at,
        )
        session.add(record)
        await session.flush()
        return record

    @staticmethod
    async def list_keys(session: AsyncSession) -> list[ApiKey]:
        """List API keys belonging to the current TenantContext."""
        tenant_id = require_tenant_id()
        stmt = (
            select(ApiKey)
            .where(ApiKey.tenant_id == tenant_id)
            .order_by(ApiKey.created_at.desc(), ApiKey.id.desc())
        )
        return list((await session.execute(stmt)).scalars().all())

    @staticmethod
    async def revoke_key(session: AsyncSession, key_id: UUID) -> bool:
        """Mark a tenant-owned API key revoked; return False when absent or foreign."""
        tenant_id = require_tenant_id()
        stmt = select(ApiKey).where(ApiKey.id == key_id, ApiKey.tenant_id == tenant_id)
        record = (await session.execute(stmt)).scalar_one_or_none()
        if record is None:
            return False
        if record.revoked_at is None:
            record.revoked_at = datetime.now(UTC)
            await session.flush()
        return True
