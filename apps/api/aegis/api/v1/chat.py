"""Tenant-scoped RAG chat endpoint (/v1/chat) supporting JSON and SSE streaming."""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.auth import Principal, get_current_principal
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.logging import get_request_id
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import (
    TenantContext,
    get_tenant_context,
    get_tenant_session,
    tenant_session_scope,
)
from aegis.db.repositories import ConversationRepository
from aegis.llm.types import AllProvidersUnavailableError
from aegis.pipeline.contracts import PipelineContext, StageVerdict
from aegis.pipeline.runner import (
    default_full_stages,
    default_post_stream_stages,
    default_pre_stream_stages,
    run_stages,
)
from aegis.privacy.service import PiiDetectorError

router = APIRouter(prefix="/chat", tags=["chat"])


class ChatRequest(BaseModel):
    """Chat payload traversing the 12-stage RAG pipeline inside verified TenantContext."""

    query: str = Field(min_length=1, max_length=16_000)
    conversation_id: UUID | None = None
    model_alias: Literal["fast", "balanced", "reasoning", "local"] = "fast"
    top_k: int = Field(default=6, ge=1, le=20)
    max_tokens: int = Field(default=1024, ge=1, le=8192)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    stream: bool = False
    format_preserving_pii: bool | None = None


class ChatUsageResponse(BaseModel):
    """Provider-reported or estimated token usage counts."""

    tokens_in: int
    tokens_out: int
    tokens_cached: int
    estimated: bool


class VerdictSummaryResponse(BaseModel):
    """Safe stage verdict metadata emitted per pipeline step."""

    stage: int
    name: str
    outcome: str
    duration_ms: float


class ChatResponse(BaseModel):
    """Non-streaming chat completion carrying citations, provider info, and stage verdicts."""

    conversation_id: UUID
    message_id: UUID | None
    answer: str
    citations: list[dict[str, object]]
    provider: str | None
    model: str | None
    fallback_used: bool
    usage: ChatUsageResponse
    verdicts: list[VerdictSummaryResponse]


def _serialize_sse(event_name: str, data: dict[str, object]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


def _verdict_dicts(verdicts: list[StageVerdict]) -> list[dict[str, object]]:
    return [
        {
            "stage": v.stage,
            "name": v.name,
            "outcome": v.outcome,
            "duration_ms": round(v.duration_ms, 2),
        }
        for v in verdicts
    ]


@router.post("", operation_id="chat", response_model=ChatResponse)
@requires(Permission.CHAT_USE)
async def chat_endpoint(
    payload: ChatRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> ChatResponse | StreamingResponse:
    """Execute stages 1..12 over tenant-scoped RAG retrieval in sync or SSE mode."""
    state: AppState = request.app.state.aegis
    if payload.conversation_id is not None:
        conversation = await ConversationRepository.get_conversation(
            session,
            payload.conversation_id,
        )
        if conversation is None:
            raise AegisError(
                status_code=404,
                code=ErrorCode.NOT_FOUND,
                title="Resource not found",
                detail="Conversation not found.",
            )
    else:
        if principal.user_id is None:
            raise AegisError(
                status_code=403,
                code=ErrorCode.FORBIDDEN,
                title="Forbidden",
                detail="Conversation creation requires a user-bound identity.",
            )
        try:
            masked_title_res = await asyncio.wait_for(
                asyncio.to_thread(
                    state.pii_engine.mask_batch_ephemeral,
                    [payload.query.strip()[:80]],
                    format_preserving=state.settings.pii_format_preserving_default,
                ),
                timeout=state.settings.pii_detector_timeout_seconds,
            )
        except (TimeoutError, PiiDetectorError) as exc:
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Sensitive data protection unavailable",
                detail="Request refused because sensitive-data inspection failed safely.",
            ) from exc

        conversation = await ConversationRepository.create_conversation(
            session,
            user_id=principal.user_id,
            title=masked_title_res.masked_texts[0][:80] or "New Conversation",
            model_alias=payload.model_alias,
        )

    req_id = get_request_id()
    use_format_preserving = (
        payload.format_preserving_pii
        if payload.format_preserving_pii is not None
        else state.settings.pii_format_preserving_default
    )
    ctx = PipelineContext(
        request_id=req_id,
        principal=principal,
        tenant_context=tenant_context,
        required_permission=Permission.CHAT_USE,
        session=session,
        state=state,
        conversation=conversation,
        query=payload.query.strip(),
        model_alias=payload.model_alias,
        max_tokens=payload.max_tokens,
        temperature=payload.temperature,
        top_k=payload.top_k,
        stream=payload.stream,
        format_preserving_pii=use_format_preserving,
    )

    if not payload.stream:
        await run_stages(ctx, default_full_stages())
        citations = list(ctx.prompt.citations) if ctx.prompt is not None else []
        return ChatResponse(
            conversation_id=conversation.id,
            message_id=ctx.assistant_message_id,
            answer=ctx.response_text,
            citations=citations,
            provider=ctx.provider,
            model=ctx.model,
            fallback_used=ctx.fallback_used,
            usage=ChatUsageResponse(
                tokens_in=ctx.tokens_in,
                tokens_out=ctx.tokens_out,
                tokens_cached=ctx.tokens_cached,
                estimated=ctx.estimated_usage,
            ),
            verdicts=[
                VerdictSummaryResponse(
                    stage=v.stage,
                    name=v.name,
                    outcome=v.outcome,
                    duration_ms=round(v.duration_ms, 2),
                )
                for v in ctx.verdicts
            ],
        )

    # Pre-stream phase: run stages 1..8 and release request DB transaction cleanly before streaming.
    await run_stages(ctx, default_pre_stream_stages())
    await session.commit()
    if ctx.llm_request is None:
        raise RuntimeError("Stage 8 failed to build LLMRequest.")

    llm_request = ctx.llm_request
    prompt_citations = list(ctx.prompt.citations) if ctx.prompt is not None else []
    conv_id = conversation.id
    pre_verdicts = list(ctx.verdicts)
    token_mappings = dict(ctx.pii_token_mappings)
    can_reveal = Permission.PII_REVEAL in principal.effective_permissions

    async def _sse_generator() -> AsyncIterator[str]:
        yield _serialize_sse(
            "stage",
            {"conversation_id": str(conv_id), "verdicts": _verdict_dicts(pre_verdicts)},
        )

        upstream = state.llm_router.stream(llm_request, tenant_plan=ctx.tenant_plan)
        collected: list[str] = []
        tokens_in = 0
        tokens_out = 0
        tokens_cached = 0
        estimated = False
        provider_name: str | None = None
        model_name: str | None = None
        fallback_used = False
        reveal_buf = ""
        hold_len = max((len(tok) for tok in token_mappings), default=0) if can_reveal else 0

        try:
            async for chunk in upstream:
                if await request.is_disconnected():
                    return
                if chunk.provider:
                    provider_name = chunk.provider
                if chunk.model:
                    model_name = chunk.model
                if chunk.fallback_used:
                    fallback_used = True
                if chunk.delta:
                    collected.append(chunk.delta)
                    if can_reveal and token_mappings and hold_len > 0:
                        reveal_buf += chunk.delta
                        if len(reveal_buf) >= hold_len:
                            replaced, _ = state.pii_engine.apply_detokenization(
                                reveal_buf,
                                token_mappings,
                            )
                            keep = hold_len - 1
                            flush_end = len(replaced) - keep if keep > 0 else len(replaced)
                            if flush_end > 0:
                                emit_delta = replaced[:flush_end]
                                reveal_buf = replaced[flush_end:]
                                yield _serialize_sse(
                                    "token",
                                    {
                                        "delta": emit_delta,
                                        "provider": provider_name,
                                        "model": model_name,
                                        "fallback_used": fallback_used,
                                    },
                                )
                            else:
                                reveal_buf = replaced
                    else:
                        yield _serialize_sse(
                            "token",
                            {
                                "delta": chunk.delta,
                                "provider": provider_name,
                                "model": model_name,
                                "fallback_used": fallback_used,
                            },
                        )
                if chunk.done:
                    tokens_in = chunk.tokens_in
                    tokens_out = chunk.tokens_out
                    tokens_cached = chunk.tokens_cached
                    estimated = chunk.estimated
            if reveal_buf:
                tail_out, _ = state.pii_engine.apply_detokenization(reveal_buf, token_mappings)
                if tail_out:
                    yield _serialize_sse(
                        "token",
                        {
                            "delta": tail_out,
                            "provider": provider_name,
                            "model": model_name,
                            "fallback_used": fallback_used,
                        },
                    )
        except AllProvidersUnavailableError:
            yield _serialize_sse(
                "error",
                {
                    "code": ErrorCode.DEPENDENCY_UNAVAILABLE,
                    "detail": "No LLM provider could complete the stream.",
                },
            )
            return
        except asyncio.CancelledError:
            raise
        finally:
            aclose_fn = getattr(upstream, "aclose", None)
            if callable(aclose_fn):
                await aclose_fn()

        full_text = "".join(collected)
        async with tenant_session_scope(
            state.session_factory,
            tenant_id=principal.tenant_id,
            principal=principal,
        ) as post_session:
            post_ctx = PipelineContext(
                request_id=req_id,
                principal=principal,
                tenant_context=tenant_context,
                required_permission=Permission.CHAT_USE,
                session=post_session,
                state=state,
                conversation=conversation,
                query=ctx.query,
                model_alias=payload.model_alias,
                stream=True,
                format_preserving_pii=use_format_preserving,
                tenant_deny_list=ctx.tenant_deny_list,
                masked_query=ctx.masked_query,
                pii_entity_counts=dict(ctx.pii_entity_counts),
                pii_token_mappings=token_mappings,
                prompt=ctx.prompt,
                masked_response_text=full_text,
                response_text=full_text,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                tokens_cached=tokens_cached,
                estimated_usage=estimated,
                provider=provider_name,
                model=model_name,
                fallback_used=fallback_used,
                verdicts=list(pre_verdicts),
            )
            await run_stages(post_ctx, default_post_stream_stages())
            msg_id = post_ctx.assistant_message_id
            all_verdicts = post_ctx.verdicts
            final_answer = post_ctx.response_text

        yield _serialize_sse(
            "done",
            {
                "conversation_id": str(conv_id),
                "message_id": str(msg_id) if msg_id is not None else None,
                "answer": final_answer,
                "citations": prompt_citations,
                "provider": provider_name,
                "model": model_name,
                "fallback_used": fallback_used,
                "usage": {
                    "tokens_in": tokens_in,
                    "tokens_out": tokens_out,
                    "tokens_cached": tokens_cached,
                    "estimated": estimated,
                },
                "verdicts": _verdict_dicts(all_verdicts),
            },
        )

    headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
    }
    if req_id:
        headers["X-Request-ID"] = req_id
    return StreamingResponse(
        _sse_generator(),
        media_type="text/event-stream",
        headers=headers,
    )
