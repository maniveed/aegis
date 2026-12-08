"""Tenant-scoped asynchronous document ingestion service shared by API and Celery worker."""

from time import perf_counter
from uuid import UUID

from opentelemetry import trace
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegis.core.config import Settings
from aegis.core.crypto import DecryptionError, KeyProvider, decrypt_column
from aegis.core.telemetry import start_safe_span
from aegis.core.tenancy import tenant_session_scope
from aegis.cost.rating import record_usage_event
from aegis.db.models import Document
from aegis.db.repositories import (
    AuditLogRepository,
    DocumentRepository,
    GuardrailEventRepository,
    IngestJobRepository,
    TenantKeyRepository,
)
from aegis.guard.contracts import GuardrailError
from aegis.guard.output_guard import sanitize_excerpt
from aegis.guard.service import GuardrailEngine, build_guardrail_engine
from aegis.llm.router import LLMRouter
from aegis.privacy.service import PiiDetectorError, PiiEngine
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
    pii_engine: PiiEngine | None = None,
    guardrail_engine: GuardrailEngine | None = None,
) -> int:
    """Decrypt staged bytes, parse, chunk, L4 scan, mask PII, embed safe chunks, and index."""
    resolved_pii = pii_engine or PiiEngine(
        spacy_model=settings.pii_spacy_model,
        timeout_seconds=settings.pii_detector_timeout_seconds,
    )
    owns_guard = guardrail_engine is None
    resolved_guard = guardrail_engine or build_guardrail_engine(settings, pii_engine=resolved_pii)
    try:
        return await _process_document_ingestion_inner(
            session_factory=session_factory,
            key_provider=key_provider,
            router=router,
            settings=settings,
            tenant_id=tenant_id,
            document_id=document_id,
            job_id=job_id,
            resolved_pii=resolved_pii,
            resolved_guard=resolved_guard,
        )
    finally:
        if owns_guard:
            resolved_guard.close()


async def _process_document_ingestion_inner(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    key_provider: KeyProvider,
    router: LLMRouter,
    settings: Settings,
    tenant_id: UUID,
    document_id: UUID,
    job_id: UUID,
    resolved_pii: PiiEngine,
    resolved_guard: GuardrailEngine,
) -> int:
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

        job = await IngestJobRepository.get_latest_for_document(session, document_id)
        parent_traceparent = job.traceparent if job is not None else None
        await IngestJobRepository.mark_processing(session, job_id)
        with start_safe_span(
            "worker.ingest_document",
            parent_traceparent=parent_traceparent,
            attributes={
                "tenant.id": str(tenant_id),
                "document.id": str(document_id),
                "job.id": str(job_id),
            },
        ):
            return await _ingest_document_body(
                session=session,
                doc=doc,
                source_enc=doc.source_enc,
                key_provider=key_provider,
                router=router,
                settings=settings,
                tenant_id=tenant_id,
                job_id=job_id,
                resolved_pii=resolved_pii,
                resolved_guard=resolved_guard,
                parent_traceparent=parent_traceparent,
            )


async def _ingest_document_body(
    *,
    session: AsyncSession,
    doc: Document,
    source_enc: bytes,
    key_provider: KeyProvider,
    router: LLMRouter,
    settings: Settings,
    tenant_id: UUID,
    job_id: UUID,
    resolved_pii: PiiEngine,
    resolved_guard: GuardrailEngine,
    parent_traceparent: str | None,
) -> int:
    try:
        t_ingest_start = perf_counter()
        dek = await TenantKeyRepository.get_dek_for_version(
            session,
            key_provider,
            doc.key_version,
        )
        raw_bytes = decrypt_column(
            raw_dek=dek,
            ciphertext=source_enc,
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

        policy = await resolved_guard.policy_service.get_active_policy(session)
        scan_res = await resolved_guard.scan_ingest_document(
            chunks=chunks,
            raw_bytes=raw_bytes,
            mime_type=parsed.mime_type,
            policy=policy,
        )
        quarantined_map: dict[int, tuple[str | None, str | None]] = {
            cv.chunk_index: (cv.layer or "L4", cv.quarantine_reason)
            for cv in scan_res.chunk_verdicts
            if cv.quarantined
        }

        # Stage 7 PII protection runs before any embedding call or indexed chunk write.
        masked_batch = await resolved_pii.tokenize_with_vault(
            session,
            key_provider,
            scope_type="document",
            scope_id=doc.id,
            texts=[doc.title, doc.filename or "", *chunks],
            ttl_seconds=settings.pii_vault_ttl_seconds,
            format_preserving=settings.pii_format_preserving_default,
            document_id=doc.id,
        )
        masked_title = masked_batch.masked_texts[0][:255]
        if masked_title and masked_title != doc.title:
            doc.title = masked_title
        masked_filename = masked_batch.masked_texts[1][:255]
        if doc.filename and masked_filename != doc.filename:
            doc.filename = masked_filename
        masked_chunks = list(masked_batch.masked_texts[2:])
        if masked_batch.entity_counts:
            await AuditLogRepository.append_event(
                session,
                actor="worker:ingest",
                action="pii.document_tokenized",
                resource=f"document:{doc.id}",
                metadata={
                    "entity_counts": masked_batch.entity_counts,
                    "tokens_created": masked_batch.tokens_created,
                },
            )

        safe_indices = [i for i in range(len(masked_chunks)) if i not in quarantined_map]
        vectors_per_chunk: list[list[float] | None] = [None] * len(masked_chunks)
        embed_res = None
        if safe_indices:
            embed_res = await router.embed_with_usage([masked_chunks[i] for i in safe_indices])
            for pos, vec in zip(safe_indices, embed_res.vectors, strict=True):
                vectors_per_chunk[pos] = vec

        chunk_rows = await DocumentRepository.complete_ingestion(
            session,
            key_provider,
            document_id=doc.id,
            parsed_text=parsed.text,
            chunk_texts=masked_chunks,
            embeddings=vectors_per_chunk,
            quarantined_chunks=quarantined_map,
        )
        ingest_cpu_ms = max(1, int((perf_counter() - t_ingest_start) * 1000))
        ingest_tokens = sum(int(row.token_count) for row in chunk_rows)
        stored_bytes = len(parsed.text.encode("utf-8")) + sum(
            len(t.encode("utf-8")) for t in masked_chunks
        )
        await record_usage_event(
            session,
            request_id=f"ingest:{doc.id}",
            feature="ingest",
            provider="internal",
            model="ingest-pipeline",
            model_alias="internal",
            document_id=doc.id,
            tokens_in=ingest_tokens,
            requests_count=1,
            cpu_ms=ingest_cpu_ms,
            stored_bytes=stored_bytes,
            estimated=False,
            traceparent=parent_traceparent,
        )
        if embed_res is not None:
            await record_usage_event(
                session,
                request_id=f"ingest_embed:{doc.id}",
                feature="embed",
                provider=embed_res.provider,
                model=embed_res.model,
                model_alias="embed",
                document_id=doc.id,
                tokens_in=embed_res.tokens_in,
                requests_count=1,
                cpu_ms=ingest_cpu_ms,
                stored_bytes=0,
                estimated=embed_res.estimated,
                traceparent=parent_traceparent,
            )
        span = trace.get_current_span()
        if span.is_recording():
            span.set_attribute("chunks.total", len(chunk_rows))
            span.set_attribute("chunks.quarantined", len(quarantined_map))
            span.set_attribute("tokens.in", ingest_tokens)
        if quarantined_map:
            for cv in scan_res.chunk_verdicts:
                if not cv.quarantined:
                    continue
                target_chunk = chunk_rows[cv.chunk_index]
                await GuardrailEventRepository.record_event(
                    session,
                    layer=cv.layer or "L4",
                    action="quarantine",
                    severity="high",
                    reason_codes=cv.reason_codes,
                    masked_excerpt=sanitize_excerpt(
                        masked_chunks[cv.chunk_index],
                        pii_engine=resolved_pii,
                    ),
                    policy_version=policy.version,
                    document_id=doc.id,
                    chunk_id=target_chunk.id,
                    classifier_score=cv.classifier_score,
                )
            await AuditLogRepository.append_event(
                session,
                actor="worker:ingest",
                action="guardrail.quarantined",
                resource=f"document:{doc.id}",
                metadata={
                    "quarantined_count": len(quarantined_map),
                    "reason_codes": list(scan_res.reason_codes),
                    "pdf_findings": [f.kind for f in scan_res.pdf_findings],
                    "policy_version": policy.version,
                },
            )
        await IngestJobRepository.mark_completed(
            session,
            job_id,
            chunk_count=len(chunk_rows),
        )
        return len(chunk_rows)
    except GuardrailError:
        await IngestJobRepository.mark_failed(
            session,
            job_id=job_id,
            document_id=doc.id,
            error_code="guardrail_scan_failed",
        )
        return 0
    except PiiDetectorError:
        await IngestJobRepository.mark_failed(
            session,
            job_id=job_id,
            document_id=doc.id,
            error_code="pii_detector_failed",
        )
        return 0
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
