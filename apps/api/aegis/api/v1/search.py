"""Tenant-scoped hybrid search endpoint (/v1/search)."""

import asyncio
import time
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.auth import Principal, get_current_principal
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
from aegis.core.telemetry import start_safe_span
from aegis.core.tenancy import get_tenant_session
from aegis.cost.budgets import apply_budget_post_call
from aegis.cost.rating import estimate_event_cost_micros, record_usage_event
from aegis.db.repositories import AuditLogRepository
from aegis.privacy.service import PiiDetectorError
from aegis.rag.retriever import hybrid_retrieve_with_usage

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
) -> SearchResponse | JSONResponse:
    """Run hybrid pgvector + PostgreSQL FTS retrieval strictly under FORCE RLS."""
    if not payload.query.strip():
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Invalid search query",
            detail="Query must contain non-whitespace characters.",
        )
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="POST:/v1/search",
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
    await enforce_tenant_rate_limits(
        session=session,
        limiter=state.rate_limiter,
        settings=state.settings,
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        api_key_id=principal.api_key_id,
        estimated_tokens=max(8, len(payload.query) // 4 + 16),
    )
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
    req_id = f"idem:{idem_key[:54]}" if idem_key is not None else get_request_id()
    t0 = time.perf_counter()
    async with state.llm_bulkhead.acquire():
        hits, embed_meta = await hybrid_retrieve_with_usage(
            session,
            state.key_provider,
            state.llm_router,
            query=safe_query,
            top_k=payload.top_k,
        )
    if embed_meta is not None:
        cpu_ms = max(1, int((time.perf_counter() - t0) * 1000))
        actor = (
            f"user:{principal.user_id}"
            if principal.user_id is not None
            else f"subject:{principal.subject}"
        )
        with start_safe_span(
            "search.embed",
            attributes={
                "tenant.id": str(principal.tenant_id),
                "request.id": req_id or "",
                "llm.provider": embed_meta.provider,
                "llm.model": embed_meta.model,
                "tokens.in": embed_meta.tokens_in,
            },
        ):
            await record_usage_event(
                session,
                request_id=f"search:{req_id}",
                feature="embed",
                provider=embed_meta.provider,
                model=embed_meta.model,
                model_alias="embed",
                tokens_in=embed_meta.tokens_in,
                requests_count=1,
                cpu_ms=cpu_ms,
                estimated=embed_meta.estimated,
            )
        delta_micros, _ = await estimate_event_cost_micros(
            session,
            provider=embed_meta.provider,
            model=embed_meta.model,
            feature="embed",
            tokens_in=embed_meta.tokens_in,
            tokens_out=0,
            tokens_cached=0,
        )
        await apply_budget_post_call(
            session,
            state.redis,
            actor=actor,
            delta_micros=delta_micros,
            trace_id=req_id,
        )
        metrics = getattr(state, "metrics", None)
        if metrics is not None:
            metrics.record_usage_metrics(
                tenant_id=principal.tenant_id,
                feature="embed",
                provider=embed_meta.provider,
                model=embed_meta.model,
                tokens_in=embed_meta.tokens_in,
                tokens_out=0,
                tokens_cached=0,
                cost_micros=delta_micros,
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
    search_resp = SearchResponse(query=safe_query, results=results_out)
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="POST:/v1/search",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_json=search_resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return search_resp
