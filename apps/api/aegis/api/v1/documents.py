"""Tenant-scoped encrypted document endpoints (/v1/documents)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.auth import Principal, get_current_principal
from aegis.core.crypto import DecryptionError
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import get_tenant_session
from aegis.db.repositories import DocumentRepository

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


def _document_not_found() -> AegisError:
    return AegisError(
        status_code=404,
        code=ErrorCode.NOT_FOUND,
        title="Resource not found",
        detail="Document not found.",
    )


@router.post(
    "",
    operation_id="createDocument",
    response_model=DocumentDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
@requires(Permission.DOC_WRITE)
async def create_document(
    payload: CreateDocumentRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> DocumentDetailResponse:
    """Encrypt and store a document and its chunks within the caller's TenantContext."""
    state: AppState = request.app.state.aegis
    if payload.chunks is not None and any(not chunk.strip() for chunk in payload.chunks):
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Invalid document chunks",
            detail="Document chunks must be non-empty strings.",
        )

    try:
        doc, chunk_rows = await DocumentRepository.create_document(
            session,
            state.key_provider,
            created_by_user_id=principal.user_id,
            title=payload.title,
            content=payload.content,
            mime_type=payload.mime_type,
            chunks=payload.chunks,
        )
    except DecryptionError as exc:
        raise AegisError(
            status_code=410,
            code=ErrorCode.KEY_SHREDDED,
            title="Tenant key unavailable",
            detail="Tenant encryption key is shredded or unavailable.",
        ) from exc

    chunk_texts = (
        payload.chunks
        if payload.chunks is not None
        else ([line for line in payload.content.splitlines() if line.strip()] or [payload.content])
    )
    return DocumentDetailResponse(
        id=doc.id,
        title=doc.title,
        mime_type=doc.mime_type,
        key_version=doc.key_version,
        content_sha256=doc.content_sha256,
        status=doc.status,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
        content=payload.content,
        chunks=[
            ChunkResponse(
                id=chunk.id,
                chunk_index=chunk.chunk_index,
                key_version=chunk.key_version,
                token_count=chunk.token_count,
                text=text,
            )
            for chunk, text in zip(chunk_rows, chunk_texts, strict=True)
        ],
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
    "/{document_id}",
    operation_id="getDocument",
    response_model=DocumentDetailResponse,
)
@requires(Permission.DOC_READ)
async def get_document(
    document_id: UUID,
    request: Request,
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
    return DocumentDetailResponse(
        id=doc.id,
        title=doc.title,
        mime_type=doc.mime_type,
        key_version=doc.key_version,
        content_sha256=doc.content_sha256,
        status=doc.status,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
        content=plaintext,
        chunks=[
            ChunkResponse(
                id=chunk.id,
                chunk_index=chunk.chunk_index,
                key_version=chunk.key_version,
                token_count=chunk.token_count,
                text=text,
            )
            for chunk, text in decrypted_chunks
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
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> Response:
    """Delete a tenant-owned document; missing or cross-tenant IDs return identical 404."""
    deleted = await DocumentRepository.delete_document(session, document_id)
    if not deleted:
        raise _document_not_found()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
