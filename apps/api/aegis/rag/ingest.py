"""Tenant-scoped asynchronous document ingestion service shared by API and Celery worker."""

from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegis.core.config import Settings
from aegis.core.crypto import DecryptionError, KeyProvider, decrypt_column
from aegis.core.tenancy import tenant_session_scope
from aegis.db.repositories import (
    DocumentRepository,
    IngestJobRepository,
    TenantKeyRepository,
)
from aegis.llm.router import LLMRouter
from aegis.rag.chunker import chunk_text
from aegis.rag.parser import DocumentParseError, parse_document_bytes


async def process_document_ingestion(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    key_provider: KeyProvider,
    router: LLMRouter,
    settings: Settings,
    tenant_id: UUID,
    document_id: UUID,
    job_id: UUID,
) -> int:
    """Decrypt staged bytes, parse, chunk, embed, and index under FORCE RLS."""
    async with tenant_session_scope(session_factory, tenant_id=tenant_id) as session:
        doc = await DocumentRepository.get_document(session, document_id)
        if doc is None or doc.source_enc is None:
            await IngestJobRepository.mark_failed(
                session,
                job_id=job_id,
                document_id=document_id,
                error_code="missing_staged_document",
            )
            return 0

        await IngestJobRepository.mark_processing(session, job_id)
        try:
            dek = await TenantKeyRepository.get_dek_for_version(
                session,
                key_provider,
                doc.key_version,
            )
            raw_bytes = decrypt_column(
                raw_dek=dek,
                ciphertext=doc.source_enc,
                tenant_id=tenant_id,
                table="documents",
                column="source_enc",
                row_id=doc.id,
            )
            parsed = parse_document_bytes(
                raw_bytes=raw_bytes,
                filename=doc.filename,
                content_type=doc.mime_type,
                max_bytes=settings.max_upload_bytes,
            )
            chunks = chunk_text(
                parsed.text,
                max_tokens=settings.chunk_size_tokens,
                overlap_tokens=settings.chunk_overlap_tokens,
            )
            if not chunks:
                raise DocumentParseError(
                    code="empty_document",
                    detail="Chunker produced zero non-empty segments.",
                )
            vectors = await router.embed(chunks)
            chunk_rows = await DocumentRepository.complete_ingestion(
                session,
                key_provider,
                document_id=doc.id,
                parsed_text=parsed.text,
                chunk_texts=chunks,
                embeddings=vectors,
            )
            await IngestJobRepository.mark_completed(
                session,
                job_id,
                chunk_count=len(chunk_rows),
            )
            return len(chunk_rows)
        except DocumentParseError as exc:
            await IngestJobRepository.mark_failed(
                session,
                job_id=job_id,
                document_id=doc.id,
                error_code=exc.code,
            )
            return 0
        except DecryptionError:
            await IngestJobRepository.mark_failed(
                session,
                job_id=job_id,
                document_id=doc.id,
                error_code="decryption_failed",
            )
            return 0
