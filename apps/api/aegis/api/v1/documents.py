"""Tenant-scoped encrypted document upload, indexing, listing, and deletion endpoints."""

import asyncio
import hashlib
import time
from datetime import datetime
from typing import Annotated
from uuid import UUID

from celery import Celery
from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import UploadFile

from aegis.core.auth import Principal, get_current_principal
from aegis.core.crypto import DecryptionError
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.idempotency import (
    compute_request_hash,
    extract_idempotency_key,
    lookup_idempotent_response,
    store_idempotent_response,
)
from aegis.core.logging import get_request_id
from aegis.core.rate_limit import enforce_tenant_rate_limits
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.telemetry import current_traceparent
from aegis.core.tenancy import get_tenant_session
from aegis.cost.budgets import apply_budget_post_call
from aegis.cost.rating import estimate_event_cost_micros, record_usage_event
from aegis.db.repositories import (
    AuditLogRepository,
    DocumentRepository,
    GuardrailEventRepository,
    IngestJobRepository,
)
from aegis.guard.output_guard import sanitize_excerpt
from aegis.privacy.service import PiiDetectorError
from aegis.rag.ingest import process_document_ingestion
from aegis.rag.parser import DocumentParseError, resolve_extension_and_mime

router = APIRouter(prefix="/documents", tags=["documents"])


class CreateDocumentRequest(BaseModel):
    """Payload to encrypt and persist a tenant-scoped document and chunks."""

    title: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1, max_length=500_000)
    mime_type: str = Field(default="text/plain", min_length=3, max_length=128)
    chunks: list[str] | None = Field(default=None, max_length=200)


class DocumentSummary(BaseModel):
    """Non-secret document metadata returned by paginated listing."""

    id: UUID
    title: str
    filename: str | None = None
    mime_type: str
    key_version: int
    content_sha256: str
    status: str
    created_at: datetime
    updated_at: datetime


class ChunkResponse(BaseModel):
    """Decrypted document chunk ordered sequentially within a document."""

    id: UUID
    chunk_index: int
    key_version: int
    token_count: int
    text: str


class DocumentDetailResponse(DocumentSummary):
    """Full decrypted document body paired with ordered decrypted chunks."""

    content: str
    chunks: list[ChunkResponse]


class DocumentUploadResponse(BaseModel):
    """Acknowledgement returned for multipart document uploads queued for Celery ingestion."""

    id: UUID
    job_id: UUID | None
    title: str
    filename: str | None
    mime_type: str
    content_sha256: str
    status: str
    deduplicated: bool


class DocumentStatusResponse(BaseModel):
    """Asynchronous ingestion progress for a tenant document."""

    document_id: UUID
    job_id: UUID | None
    document_status: str
    job_status: str
    chunk_count: int
    error_code: str | None
    updated_at: datetime


def _document_not_found() -> AegisError:
    return AegisError(
        status_code=404,
        code=ErrorCode.NOT_FOUND,
        title="Resource not found",
        detail="Document not found.",
    )


def _enqueue_ingest_task(
    *,
    redis_url: str,
    tenant_id: UUID,
    document_id: UUID,
    job_id: UUID,
) -> None:
    dispatcher = Celery("aegis", broker=redis_url, backend=redis_url)
    dispatcher.send_task(
        "aegis.ingest_document",
        kwargs={
            "tenant_id": str(tenant_id),
            "document_id": str(document_id),
            "job_id": str(job_id),
        },
    )


@router.post(
    "",
    operation_id="createDocument",
    response_model=DocumentDetailResponse | DocumentUploadResponse,
    status_code=status.HTTP_201_CREATED,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {"$ref": "#/components/schemas/CreateDocumentRequest"}
                },
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {"type": "string", "format": "binary"},
                            "title": {"type": "string", "maxLength": 255},
                        },
                    }
                },
            },
        }
    },
)
@requires(Permission.DOC_WRITE)
async def create_document(
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> DocumentDetailResponse | JSONResponse:
    """Create a document via synchronous JSON or queued multipart upload (.txt/.md/.pdf/.docx)."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    await enforce_tenant_rate_limits(
        session=session,
        limiter=state.rate_limiter,
        settings=state.settings,
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        api_key_id=principal.api_key_id,
        estimated_tokens=32,
    )
    content_type = request.headers.get("content-type", "").lower()

    if content_type.startswith("multipart/form-data"):
        return await _handle_multipart_upload(
            request=request,
            state=state,
            principal=principal,
            session=session,
            idem_key=idem_key,
        )

    try:
        raw_json = await request.json()
    except Exception as exc:
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Invalid request payload",
            detail="Request body must be valid JSON or multipart/form-data.",
        ) from exc

    payload = CreateDocumentRequest.model_validate(raw_json)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="POST:/v1/documents",
            idempotency_key=idem_key,
            request_hash=req_hash,
            metrics=state.metrics,
        )
        if cached is not None:
            return JSONResponse(
                status_code=cached[0],
                content=cached[1],
                headers={"X-Idempotency-Replayed": "true"},
            )
    if payload.chunks is not None and any(not chunk.strip() for chunk in payload.chunks):
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Invalid document chunks",
            detail="Document chunks must be non-empty strings.",
        )

    chunk_texts = (
        payload.chunks
        if payload.chunks is not None
        else ([line for line in payload.content.splitlines() if line.strip()] or [payload.content])
    )
    try:
        masked_pre = await asyncio.wait_for(
            asyncio.to_thread(
                state.pii_engine.mask_batch_ephemeral,
                [payload.title, *chunk_texts],
                format_preserving=state.settings.pii_format_preserving_default,
            ),
            timeout=state.settings.pii_detector_timeout_seconds,
        )
    except (TimeoutError, PiiDetectorError) as exc:
        raise AegisError(
            status_code=503,
            code=ErrorCode.DEPENDENCY_UNAVAILABLE,
            title="Sensitive data protection unavailable",
            detail="Document upload refused because PII inspection failed safely.",
        ) from exc

    safe_title = masked_pre.masked_texts[0][:255] or payload.title
    safe_chunks = list(masked_pre.masked_texts[1:])
    policy = await state.guardrail_engine.policy_service.get_active_policy(session)
    scan_res = await state.guardrail_engine.scan_ingest_document(
        chunks=chunk_texts,
        raw_bytes=None,
        mime_type=payload.mime_type,
        policy=policy,
    )
    quarantined_map: dict[int, tuple[str | None, str | None]] = {
        cv.chunk_index: (cv.layer or "L4", cv.quarantine_reason)
        for cv in scan_res.chunk_verdicts
        if cv.quarantined
    }
    t_ingest_start = time.perf_counter()
    safe_indices = [i for i in range(len(safe_chunks)) if i not in quarantined_map]
    vectors_per_chunk: list[list[float] | None] = [None] * len(safe_chunks)
    embed_res = None
    if safe_indices:
        async with state.ingest_bulkhead.acquire():
            embed_res = await state.llm_router.embed_with_usage(
                [safe_chunks[i] for i in safe_indices]
            )
        for pos, vec in zip(safe_indices, embed_res.vectors, strict=True):
            vectors_per_chunk[pos] = vec

    try:
        doc, chunk_rows = await DocumentRepository.create_document(
            session,
            state.key_provider,
            created_by_user_id=principal.user_id,
            title=safe_title,
            content=payload.content,
            mime_type=payload.mime_type,
            chunks=safe_chunks,
            embeddings=vectors_per_chunk,
            quarantined_chunks=quarantined_map,
        )
    except DecryptionError as exc:
        raise AegisError(
            status_code=410,
            code=ErrorCode.KEY_SHREDDED,
            title="Tenant key unavailable",
            detail="Tenant encryption key is shredded or unavailable.",
        ) from exc

    ingest_cpu_ms = max(1, int((time.perf_counter() - t_ingest_start) * 1000))
    ingest_tokens = sum(int(chunk.token_count) for chunk in chunk_rows)
    stored_bytes = len(payload.content.encode("utf-8")) + sum(
        len(t.encode("utf-8")) for t in safe_chunks
    )
    req_id = get_request_id()
    actor = (
        f"user:{principal.user_id}"
        if principal.user_id is not None
        else f"subject:{principal.subject}"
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
    )
    ingest_delta, _ = await estimate_event_cost_micros(
        session,
        provider="internal",
        model="ingest-pipeline",
        feature="ingest",
        tokens_in=ingest_tokens,
        tokens_out=0,
        tokens_cached=0,
    )
    total_delta = ingest_delta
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
        )
        embed_delta, _ = await estimate_event_cost_micros(
            session,
            provider=embed_res.provider,
            model=embed_res.model,
            feature="embed",
            tokens_in=embed_res.tokens_in,
            tokens_out=0,
            tokens_cached=0,
        )
        total_delta += embed_delta
    await apply_budget_post_call(
        session,
        state.redis,
        actor=actor,
        delta_micros=total_delta,
        trace_id=req_id,
    )
    metrics = getattr(state, "metrics", None)
    if metrics is not None:
        metrics.record_usage_metrics(
            tenant_id=principal.tenant_id,
            feature="ingest",
            provider="internal",
            model="ingest-pipeline",
            tokens_in=ingest_tokens,
            tokens_out=0,
            tokens_cached=0,
            cost_micros=ingest_delta,
        )
        if embed_res is not None:
            metrics.record_usage_metrics(
                tenant_id=principal.tenant_id,
                feature="embed",
                provider=embed_res.provider,
                model=embed_res.model,
                tokens_in=embed_res.tokens_in,
                tokens_out=0,
                tokens_cached=0,
                cost_micros=max(0, total_delta - ingest_delta),
            )

    if quarantined_map:
        actor = (
            f"user:{principal.user_id}"
            if principal.user_id is not None
            else f"subject:{principal.subject}"
        )
        req_id = get_request_id()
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
                    safe_chunks[cv.chunk_index],
                    pii_engine=state.pii_engine,
                ),
                policy_version=policy.version,
                request_id=req_id,
                document_id=doc.id,
                chunk_id=target_chunk.id,
                classifier_score=cv.classifier_score,
            )
        await AuditLogRepository.append_event(
            session,
            actor=actor,
            action="guardrail.quarantined",
            resource=f"document:{doc.id}",
            trace_id=req_id,
            metadata={
                "quarantined_count": len(quarantined_map),
                "reason_codes": list(scan_res.reason_codes),
                "policy_version": policy.version,
            },
        )

    can_reveal = Permission.PII_REVEAL in principal.effective_permissions
    if can_reveal:
        response_content = payload.content
        response_chunks = [
            ChunkResponse(
                id=chunk.id,
                chunk_index=chunk.chunk_index,
                key_version=chunk.key_version,
                token_count=chunk.token_count,
                text=text,
            )
            for chunk, text in zip(chunk_rows, chunk_texts, strict=True)
        ]
    else:
        masked_full = await asyncio.to_thread(
            state.pii_engine.mask_batch_ephemeral,
            [payload.content],
            format_preserving=state.settings.pii_format_preserving_default,
        )
        response_content = masked_full.masked_texts[0]
        response_chunks = [
            ChunkResponse(
                id=chunk.id,
                chunk_index=chunk.chunk_index,
                key_version=chunk.key_version,
                token_count=chunk.token_count,
                text=text,
            )
            for chunk, text in zip(chunk_rows, safe_chunks, strict=True)
        ]

    detail_resp = DocumentDetailResponse(
        id=doc.id,
        title=doc.title,
        filename=doc.filename,
        mime_type=doc.mime_type,
        key_version=doc.key_version,
        content_sha256=doc.content_sha256,
        status=doc.status,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
        content=response_content,
        chunks=response_chunks,
    )
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="POST:/v1/documents",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=status.HTTP_201_CREATED,
            response_json=detail_resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return detail_resp


async def _handle_multipart_upload(
    *,
    request: Request,
    state: AppState,
    principal: Principal,
    session: AsyncSession,
    idem_key: str | None = None,
) -> JSONResponse:
    form = await request.form()
    try:
        upload = form.get("file")
        if not isinstance(upload, UploadFile):
            raise AegisError(
                status_code=422,
                code=ErrorCode.VALIDATION_ERROR,
                title="Missing upload file",
                detail="Multipart request must include a 'file' field.",
            )
        raw_title = form.get("title")
        filename = upload.filename or "document.txt"
        raw_bytes = await upload.read()
    finally:
        await form.close()

    if not raw_bytes:
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Empty upload",
            detail="Uploaded file must not be empty.",
        )
    if len(raw_bytes) > state.settings.max_upload_bytes:
        raise AegisError(
            status_code=413,
            code=ErrorCode.BAD_REQUEST,
            title="Upload too large",
            detail=(
                f"Uploaded file exceeds maximum size of {state.settings.max_upload_bytes} bytes."
            ),
        )

    try:
        _, canonical_mime = resolve_extension_and_mime(
            filename=filename,
            content_type=upload.content_type,
        )
    except DocumentParseError as exc:
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Unsupported document type",
            detail=exc.detail,
        ) from exc

    content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    req_hash = compute_request_hash(
        {
            "filename": filename,
            "title": raw_title if isinstance(raw_title, str) else None,
            "sha256": content_sha256,
        }
    )
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="POST:/v1/documents:multipart",
            idempotency_key=idem_key,
            request_hash=req_hash,
            metrics=state.metrics,
        )
        if cached is not None:
            return JSONResponse(
                status_code=cached[0],
                content=cached[1],
                headers={"X-Idempotency-Replayed": "true"},
            )
    existing = await DocumentRepository.find_by_sha256(session, content_sha256)
    req_id = get_request_id()
    headers = {"X-Request-ID": req_id} if req_id else None

    if existing is not None:
        latest_job = await IngestJobRepository.get_latest_for_document(session, existing.id)
        dedup_body = DocumentUploadResponse(
            id=existing.id,
            job_id=latest_job.id if latest_job is not None else None,
            title=existing.title,
            filename=existing.filename,
            mime_type=existing.mime_type,
            content_sha256=existing.content_sha256,
            status=existing.status,
            deduplicated=True,
        )
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content=dedup_body.model_dump(mode="json"),
            headers=headers,
        )

    resolved_title = (
        raw_title.strip() if isinstance(raw_title, str) and raw_title.strip() else filename[:255]
    )
    try:
        meta_masked = await asyncio.wait_for(
            asyncio.to_thread(
                state.pii_engine.mask_batch_ephemeral,
                [resolved_title, filename[:255]],
                format_preserving=state.settings.pii_format_preserving_default,
            ),
            timeout=state.settings.pii_detector_timeout_seconds,
        )
    except (TimeoutError, PiiDetectorError) as exc:
        raise AegisError(
            status_code=503,
            code=ErrorCode.DEPENDENCY_UNAVAILABLE,
            title="Sensitive data protection unavailable",
            detail="Document upload refused because metadata PII inspection failed safely.",
        ) from exc
    safe_title = meta_masked.masked_texts[0][:255] or "Uploaded Document"
    safe_filename = meta_masked.masked_texts[1][:255] or "document.txt"

    try:
        doc = await DocumentRepository.create_pending_upload(
            session,
            state.key_provider,
            created_by_user_id=principal.user_id,
            title=safe_title,
            filename=safe_filename,
            mime_type=canonical_mime,
            raw_bytes=raw_bytes,
            content_sha256=content_sha256,
        )
    except DecryptionError as exc:
        raise AegisError(
            status_code=410,
            code=ErrorCode.KEY_SHREDDED,
            title="Tenant key unavailable",
            detail="Tenant encryption key is shredded or unavailable.",
        ) from exc

    job = await IngestJobRepository.create_job(
        session,
        document_id=doc.id,
        traceparent=current_traceparent(),
    )
    doc_id = doc.id
    job_id = job.id
    final_status = doc.status

    if state.settings.celery_task_always_eager:
        # Commit staged upload so the independent eager task transaction sees it cleanly.
        await session.commit()
        processed_chunks = await process_document_ingestion(
            session_factory=state.session_factory,
            key_provider=state.key_provider,
            router=state.llm_router,
            settings=state.settings,
            tenant_id=principal.tenant_id,
            document_id=doc_id,
            job_id=job_id,
            pii_engine=state.pii_engine,
            guardrail_engine=state.guardrail_engine,
        )
        final_status = "ready" if processed_chunks > 0 else "failed"
    else:
        await session.commit()
        await asyncio.to_thread(
            _enqueue_ingest_task,
            redis_url=state.settings.redis_url,
            tenant_id=principal.tenant_id,
            document_id=doc_id,
            job_id=job_id,
        )

    body = DocumentUploadResponse(
        id=doc_id,
        job_id=job_id,
        title=safe_title,
        filename=safe_filename,
        mime_type=canonical_mime,
        content_sha256=content_sha256,
        status=final_status,
        deduplicated=False,
    )
    body_json = body.model_dump(mode="json")
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="POST:/v1/documents:multipart",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=status.HTTP_202_ACCEPTED,
            response_json=body_json,
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content=body_json,
        headers=headers,
    )


@router.get("", operation_id="listDocuments", response_model=list[DocumentSummary])
@requires(Permission.DOC_READ)
async def list_documents(
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[DocumentSummary]:
    """List document metadata strictly within the caller's TenantContext."""
    rows = await DocumentRepository.list_documents(session, limit=limit, offset=offset)
    return [
        DocumentSummary(
            id=row.id,
            title=row.title,
            filename=row.filename,
            mime_type=row.mime_type,
            key_version=row.key_version,
            content_sha256=row.content_sha256,
            status=row.status,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )
        for row in rows
    ]


@router.get(
    "/{document_id}/status",
    operation_id="getDocumentStatus",
    response_model=DocumentStatusResponse,
)
@requires(Permission.DOC_READ)
async def get_document_status(
    document_id: UUID,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> DocumentStatusResponse:
    """Return ingestion progress for a tenant document, or uniform 404."""
    doc = await DocumentRepository.get_document(session, document_id)
    if doc is None:
        raise _document_not_found()
    job = await IngestJobRepository.get_latest_for_document(session, doc.id)
    return DocumentStatusResponse(
        document_id=doc.id,
        job_id=job.id if job is not None else None,
        document_status=doc.status,
        job_status=job.status if job is not None else doc.status,
        chunk_count=job.chunk_count if job is not None else 0,
        error_code=job.error_code if job is not None else None,
        updated_at=job.updated_at if job is not None else doc.updated_at,
    )


@router.get(
    "/{document_id}",
    operation_id="getDocument",
    response_model=DocumentDetailResponse,
)
@requires(Permission.DOC_READ)
async def get_document(
    document_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> DocumentDetailResponse:
    """Fetch and decrypt a document; returns uniform 404 for missing or cross-tenant IDs."""
    state: AppState = request.app.state.aegis
    try:
        result = await DocumentRepository.get_document_with_chunks(
            session,
            state.key_provider,
            document_id,
        )
    except DecryptionError as exc:
        raise AegisError(
            status_code=410,
            code=ErrorCode.KEY_SHREDDED,
            title="Document unreadable",
            detail="Document ciphertext could not be authenticated or key was shredded.",
        ) from exc

    if result is None:
        raise _document_not_found()

    doc, plaintext, decrypted_chunks = result
    can_view_quarantined = Permission.GUARDRAIL_EDIT in principal.effective_permissions
    if not can_view_quarantined:
        decrypted_chunks = [(c, txt) for c, txt in decrypted_chunks if not c.quarantined]
    can_reveal = Permission.PII_REVEAL in principal.effective_permissions
    req_id = get_request_id()
    if not can_reveal:
        try:
            masked_res = await asyncio.wait_for(
                asyncio.to_thread(
                    state.pii_engine.mask_batch_ephemeral,
                    [plaintext, *(text for _, text in decrypted_chunks)],
                    format_preserving=state.settings.pii_format_preserving_default,
                ),
                timeout=state.settings.pii_detector_timeout_seconds,
            )
        except (TimeoutError, PiiDetectorError) as exc:
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Sensitive data protection unavailable",
                detail="Document retrieval refused because PII inspection failed safely.",
            ) from exc
        out_content = masked_res.masked_texts[0]
        chunk_texts_out = list(masked_res.masked_texts[1:])
    else:
        _, dets = await state.pii_engine.detect_async(plaintext)
        out_content = plaintext
        chunk_texts_out = []
        for _, text in decrypted_chunks:
            detok, _ = await state.pii_engine.detokenize_from_vault(
                session,
                state.key_provider,
                scope_type="document",
                scope_id=doc.id,
                text=text,
            )
            chunk_texts_out.append(detok)
        has_chunk_diff = any(
            t != orig for (_, orig), t in zip(decrypted_chunks, chunk_texts_out, strict=True)
        )
        if dets or has_chunk_diff:
            actor = (
                f"user:{principal.user_id}"
                if principal.user_id is not None
                else f"subject:{principal.subject}"
            )
            await AuditLogRepository.append_event(
                session,
                actor=actor,
                action="pii.reveal",
                resource=f"document:{doc.id}",
                trace_id=req_id,
                metadata={"scope": "document_detail", "entity_count": len(dets)},
            )

    return DocumentDetailResponse(
        id=doc.id,
        title=doc.title,
        filename=doc.filename,
        mime_type=doc.mime_type,
        key_version=doc.key_version,
        content_sha256=doc.content_sha256,
        status=doc.status,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
        content=out_content,
        chunks=[
            ChunkResponse(
                id=chunk.id,
                chunk_index=chunk.chunk_index,
                key_version=chunk.key_version,
                token_count=chunk.token_count,
                text=text_out,
            )
            for (chunk, _), text_out in zip(decrypted_chunks, chunk_texts_out, strict=True)
        ],
    )


@router.delete(
    "/{document_id}",
    operation_id="deleteDocument",
    status_code=status.HTTP_204_NO_CONTENT,
)
@requires(Permission.DOC_DELETE)
async def delete_document(
    document_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> Response:
    """Delete a tenant-owned document; missing or cross-tenant IDs return identical 404."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    endpoint = f"DELETE:/v1/documents/{document_id}"
    req_hash = compute_request_hash({"document_id": str(document_id)})
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint=endpoint,
            idempotency_key=idem_key,
            request_hash=req_hash,
            metrics=state.metrics,
        )
        if cached is not None:
            return Response(
                status_code=status.HTTP_204_NO_CONTENT,
                headers={"X-Idempotency-Replayed": "true"},
            )
    deleted = await DocumentRepository.delete_document(session, document_id)
    if not deleted:
        raise _document_not_found()
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint=endpoint,
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=status.HTTP_204_NO_CONTENT,
            response_json={"deleted": True},
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
