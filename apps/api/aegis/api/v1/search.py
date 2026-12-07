"""Tenant-scoped hybrid search endpoint (/v1/search)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.errors import AegisError, ErrorCode
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import get_tenant_session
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
    hits = await hybrid_retrieve(
        session,
        state.key_provider,
        state.llm_router,
        query=payload.query,
        top_k=payload.top_k,
    )
    return SearchResponse(
        query=payload.query,
        results=[
            SearchHitResponse(
                document_id=hit.document_id,
                document_title=hit.document_title,
                chunk_id=hit.chunk_id,
                chunk_index=hit.chunk_index,
                score=round(hit.rrf_score, 6),
                text=hit.text,
            )
            for hit in hits
        ],
    )
