"""Tenant-scoped hybrid search endpoint (/v1/search)."""

import asyncio
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.auth import Principal, get_current_principal
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.logging import get_request_id
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import get_tenant_session
from aegis.db.repositories import AuditLogRepository
from aegis.privacy.service import PiiDetectorError
from aegis.rag.retriever import hybrid_retrieve

router = APIRouter(prefix="/search", tags=["search"])


class SearchRequest(BaseModel):
    """Query payload evaluated strictly inside the caller's TenantContext."""

    query: str = Field(min_length=1, max_length=2000)
    top_k: int = Field(default=6, ge=1, le=20)


class SearchHitResponse(BaseModel):
    """Decrypted chunk match scored via hybrid vector + FTS RRF."""

    document_id: UUID
    document_title: str
    chunk_id: UUID
    chunk_index: int
    score: float
    text: str


class SearchResponse(BaseModel):
    """Search response containing tenant-scoped cited chunks."""

    query: str
    results: list[SearchHitResponse]


@router.post("", operation_id="searchDocuments", response_model=SearchResponse)
@requires(Permission.DOC_READ)
async def search_documents(
    payload: SearchRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> SearchResponse:
    """Run hybrid pgvector + PostgreSQL FTS retrieval strictly under FORCE RLS."""
    if not payload.query.strip():
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Invalid search query",
            detail="Query must contain non-whitespace characters.",
        )
    state: AppState = request.app.state.aegis
    try:
        masked_q = await asyncio.wait_for(
            asyncio.to_thread(
                state.pii_engine.mask_batch_ephemeral,
                [payload.query],
                format_preserving=state.settings.pii_format_preserving_default,
            ),
            timeout=state.settings.pii_detector_timeout_seconds,
        )
    except (TimeoutError, PiiDetectorError) as exc:
        raise AegisError(
            status_code=503,
            code=ErrorCode.DEPENDENCY_UNAVAILABLE,
            title="Sensitive data protection unavailable",
            detail="Search refused because query PII inspection failed safely.",
        ) from exc

    safe_query = masked_q.masked_texts[0]
    hits = await hybrid_retrieve(
        session,
        state.key_provider,
        state.llm_router,
        query=safe_query,
        top_k=payload.top_k,
    )
    can_reveal = Permission.PII_REVEAL in principal.effective_permissions
    results_out: list[SearchHitResponse] = []
    revealed_hits = 0
    for hit in hits:
        text_out = hit.text
        title_out = hit.document_title
        if can_reveal:
            detok_text, reps = await state.pii_engine.detokenize_from_vault(
                session,
                state.key_provider,
                scope_type="document",
                scope_id=hit.document_id,
                text=hit.text,
            )
            text_out = detok_text
            revealed_hits += reps
        else:
            masked_hit = await asyncio.to_thread(
                state.pii_engine.mask_batch_ephemeral,
                [hit.document_title, hit.text],
                format_preserving=state.settings.pii_format_preserving_default,
            )
            title_out = masked_hit.masked_texts[0]
            text_out = masked_hit.masked_texts[1]
        results_out.append(
            SearchHitResponse(
                document_id=hit.document_id,
                document_title=title_out,
                chunk_id=hit.chunk_id,
                chunk_index=hit.chunk_index,
                score=round(hit.rrf_score, 6),
                text=text_out,
            )
        )
    if can_reveal and revealed_hits > 0:
        actor = (
            f"user:{principal.user_id}"
            if principal.user_id is not None
            else f"subject:{principal.subject}"
        )
        await AuditLogRepository.append_event(
            session,
            actor=actor,
            action="pii.reveal",
            resource="search:documents",
            trace_id=get_request_id(),
            metadata={"replacements": revealed_hits, "scope": "search"},
        )
    return SearchResponse(query=safe_query, results=results_out)
