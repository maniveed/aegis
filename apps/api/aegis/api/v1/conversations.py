"""Tenant-scoped conversation thread endpoints (/v1/conversations)."""

import asyncio
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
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
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import get_tenant_session
from aegis.db.repositories import (
    AuditLogRepository,
    ConversationRepository,
    MessageRepository,
)
from aegis.privacy.service import PiiDetectorError

router = APIRouter(prefix="/conversations", tags=["conversations"])


class CreateConversationRequest(BaseModel):
    """Payload to start a conversation thread bound to caller's TenantContext."""

    title: str = Field(min_length=1, max_length=255)
    model_alias: str = Field(default="fast", min_length=1, max_length=128)


class ConversationResponse(BaseModel):
    """Conversation summary returned to the owning tenant."""

    id: UUID
    user_id: UUID
    title: str
    model_alias: str
    status: str
    created_at: datetime
    updated_at: datetime


class MessageResponse(BaseModel):
    """Decrypted turn belonging to a tenant conversation."""

    id: UUID
    seq: int
    role: str
    content: str
    citations: list[dict[str, object]]
    provider: str | None
    model: str | None
    tokens_in: int
    tokens_out: int
    created_at: datetime


def _conversation_not_found() -> AegisError:
    return AegisError(
        status_code=404,
        code=ErrorCode.NOT_FOUND,
        title="Resource not found",
        detail="Conversation not found.",
    )


@router.post(
    "",
    operation_id="createConversation",
    response_model=ConversationResponse,
    status_code=status.HTTP_201_CREATED,
)
@requires(Permission.CHAT_USE)
async def create_conversation(
    payload: CreateConversationRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> ConversationResponse | JSONResponse:
    """Create a conversation thread strictly within the verified tenant boundary."""
    if principal.user_id is None:
        raise AegisError(
            status_code=403,
            code=ErrorCode.FORBIDDEN,
            title="Forbidden",
            detail="Conversation creation requires a user-bound identity.",
        )

    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="POST:/v1/conversations",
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
    try:
        masked_title_res = await asyncio.wait_for(
            asyncio.to_thread(
                state.pii_engine.mask_batch_ephemeral,
                [payload.title],
                format_preserving=state.settings.pii_format_preserving_default,
            ),
            timeout=state.settings.pii_detector_timeout_seconds,
        )
    except (TimeoutError, PiiDetectorError) as exc:
        raise AegisError(
            status_code=503,
            code=ErrorCode.DEPENDENCY_UNAVAILABLE,
            title="Sensitive data protection unavailable",
            detail="Conversation creation refused because PII inspection failed safely.",
        ) from exc

    conv = await ConversationRepository.create_conversation(
        session,
        user_id=principal.user_id,
        title=masked_title_res.masked_texts[0][:255] or "New Conversation",
        model_alias=payload.model_alias,
    )
    conv_resp = ConversationResponse(
        id=conv.id,
        user_id=conv.user_id,
        title=conv.title,
        model_alias=conv.model_alias,
        status=conv.status,
        created_at=conv.created_at,
        updated_at=conv.updated_at,
    )
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="POST:/v1/conversations",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=status.HTTP_201_CREATED,
            response_json=conv_resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return conv_resp


@router.get("", operation_id="listConversations", response_model=list[ConversationResponse])
@requires(Permission.CHAT_USE)
async def list_conversations(
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ConversationResponse]:
    """List conversations belonging solely to the caller's TenantContext."""
    rows = await ConversationRepository.list_conversations(session, limit=limit, offset=offset)
    return [
        ConversationResponse(
            id=row.id,
            user_id=row.user_id,
            title=row.title,
            model_alias=row.model_alias,
            status=row.status,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )
        for row in rows
    ]


@router.get(
    "/{conversation_id}",
    operation_id="getConversation",
    response_model=ConversationResponse,
)
@requires(Permission.CHAT_USE)
async def get_conversation(
    conversation_id: UUID,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> ConversationResponse:
    """Fetch a conversation; missing and foreign-tenant IDs return an identical 404."""
    row = await ConversationRepository.get_conversation(session, conversation_id)
    if row is None:
        raise _conversation_not_found()
    return ConversationResponse(
        id=row.id,
        user_id=row.user_id,
        title=row.title,
        model_alias=row.model_alias,
        status=row.status,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


@router.get(
    "/{conversation_id}/messages",
    operation_id="listConversationMessages",
    response_model=list[MessageResponse],
)
@requires(Permission.CHAT_USE)
async def list_conversation_messages(
    conversation_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> list[MessageResponse]:
    """Return conversation messages, revealing raw PII only to callers with pii:reveal."""
    conv = await ConversationRepository.get_conversation(session, conversation_id)
    if conv is None:
        raise _conversation_not_found()

    state: AppState = request.app.state.aegis
    can_reveal = Permission.PII_REVEAL in principal.effective_permissions
    rows, revealed_turns = await MessageRepository.list_messages_for_caller(
        session,
        state.key_provider,
        conversation_id=conv.id,
        reveal_pii=can_reveal,
    )
    if can_reveal and revealed_turns > 0:
        actor = (
            f"user:{principal.user_id}"
            if principal.user_id is not None
            else f"api_key:{principal.api_key_id or principal.subject}"
        )
        await AuditLogRepository.append_event(
            session,
            actor=actor,
            action="pii.reveal",
            resource=f"conversation:{conv.id}",
            trace_id=get_request_id(),
            metadata={"revealed_turns": revealed_turns, "scope": "conversation_messages"},
        )
    return [
        MessageResponse(
            id=msg.id,
            seq=msg.seq,
            role=msg.role,
            content=text,
            citations=list(msg.citations),
            provider=msg.provider,
            model=msg.model,
            tokens_in=msg.tokens_in,
            tokens_out=msg.tokens_out,
            created_at=msg.created_at,
        )
        for msg, text in rows
    ]
