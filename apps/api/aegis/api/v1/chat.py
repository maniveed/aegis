"""Tenant-scoped RAG chat endpoint (/v1/chat) supporting JSON and SSE streaming."""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse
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
from aegis.core.rate_limit import TenantQuotaProfile, enforce_tenant_rate_limits_with_quota
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import (
    TenantContext,
    get_tenant_context,
    tenant_session_scope,
)
from aegis.db.repositories import (
    AuditLogRepository,
    ConversationRepository,
    GuardrailEventRepository,
)
from aegis.guard.policy_service import parse_policy_yaml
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
    reason_codes: list[str] = Field(default_factory=list)
    budget_degraded: bool = False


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


async def _enforce_chat_ingress_limits(
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
) -> TenantQuotaProfile:
    """Enforce tenant/user/API-key rate limits before checking out a DB session."""
    state: AppState = request.app.state.aegis
    cl = request.headers.get("content-length")
    est_tokens = max(16, (int(cl) // 4) + 32) if cl is not None and cl.isdigit() else 48
    limiter = getattr(state, "rate_limiter", None)
    if limiter is None:
        return TenantQuotaProfile(
            rpm_limit=state.settings.rate_limit_tenant_rpm,
            tpm_limit=state.settings.rate_limit_tenant_tpm,
            burst_multiplier=state.settings.rate_limit_burst_multiplier,
            wfq_weight=100,
            concurrent_llm_limit=state.settings.llm_bulkhead_max_concurrency,
        )
    _, quota = await enforce_tenant_rate_limits_with_quota(
        session=None,
        session_factory=state.session_factory,
        limiter=limiter,
        settings=state.settings,
        tenant_id=tenant_context.tenant_id,
        user_id=principal.user_id,
        api_key_id=principal.api_key_id,
        estimated_tokens=est_tokens,
    )
    return quota


@router.post("", operation_id="chat", response_model=ChatResponse)
@requires(Permission.CHAT_USE)
async def chat_endpoint(
    payload: ChatRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
    quota: Annotated[TenantQuotaProfile, Depends(_enforce_chat_ingress_limits)],
) -> ChatResponse | StreamingResponse | JSONResponse:
    """Execute stages 1..12 over tenant-scoped RAG retrieval in sync or SSE mode."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    req_id = f"idem:{idem_key[:58]}" if idem_key is not None else get_request_id()
    use_format_preserving = (
        payload.format_preserving_pii
        if payload.format_preserving_pii is not None
        else state.settings.pii_format_preserving_default
    )

    async def _prepare_context(
        session: AsyncSession,
        *,
        wfq_scheduled: bool,
    ) -> tuple[UUID, PipelineContext]:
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
            rate_limit_checked=True,
            wfq_scheduled=wfq_scheduled,
            wfq_weight=quota.wfq_weight,
            concurrent_llm_limit=quota.concurrent_llm_limit,
        )
        return conversation.id, ctx

    if not payload.stream:
        async with (
            state.wfq_scheduler.schedule(
                tenant_id=tenant_context.tenant_id,
                weight=quota.wfq_weight,
                cost=1,
                tenant_max_concurrency=quota.concurrent_llm_limit,
            ),
            tenant_session_scope(
                state.session_factory,
                tenant_id=principal.tenant_id,
                principal=principal,
            ) as session,
        ):
            if idem_key is not None:
                cached = await lookup_idempotent_response(
                    session,
                    endpoint="POST:/v1/chat",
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
            conv_id, ctx = await _prepare_context(session, wfq_scheduled=True)
            await run_stages(ctx, default_full_stages())
            citations = list(ctx.prompt.citations) if ctx.prompt is not None else []
            chat_resp = ChatResponse(
                conversation_id=conv_id,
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
                reason_codes=list(dict.fromkeys(ctx.guardrail_reason_codes)),
                budget_degraded=ctx.budget_degraded,
            )
            if idem_key is not None:
                await store_idempotent_response(
                    session,
                    endpoint="POST:/v1/chat",
                    idempotency_key=idem_key,
                    request_hash=req_hash,
                    status_code=200,
                    response_json=chat_resp.model_dump(mode="json"),
                    ttl_seconds=state.settings.idempotency_ttl_seconds,
                )
            return chat_resp

    async with (
        state.wfq_scheduler.schedule(
            tenant_id=tenant_context.tenant_id,
            weight=quota.wfq_weight,
            cost=1,
            tenant_max_concurrency=quota.concurrent_llm_limit,
        ),
        tenant_session_scope(
            state.session_factory,
            tenant_id=principal.tenant_id,
            principal=principal,
        ) as session,
    ):
        if idem_key is not None:
            await lookup_idempotent_response(
                session,
                endpoint="POST:/v1/chat",
                idempotency_key=idem_key,
                request_hash=req_hash,
                metrics=state.metrics,
            )
        conv_id, ctx = await _prepare_context(session, wfq_scheduled=False)
        if idem_key is not None:
            await store_idempotent_response(
                session,
                endpoint="POST:/v1/chat",
                idempotency_key=idem_key,
                request_hash=req_hash,
                status_code=200,
                response_json={"streamed": True, "request_id": req_id},
                ttl_seconds=state.settings.idempotency_ttl_seconds,
            )

        # Pre-stream phase: run stages 1..8 and release DB transaction cleanly before SSE.
        await run_stages(ctx, default_pre_stream_stages())
    if ctx.llm_request is None:
        raise RuntimeError("Stage 8 failed to build LLMRequest.")

    llm_request = ctx.llm_request
    prompt_citations = list(ctx.prompt.citations) if ctx.prompt is not None else []
    pre_verdicts = list(ctx.verdicts)
    token_mappings = dict(ctx.pii_token_mappings)
    can_reveal = Permission.PII_REVEAL in principal.effective_permissions
    active_policy = ctx.guardrail_policy or parse_policy_yaml("version: 1")
    system_prompt_text = ctx.prompt.system_prompt if ctx.prompt is not None else None
    own_canary = ctx.system_canary
    canary_index = dict(ctx.canary_index)
    pre_reasons = list(ctx.guardrail_reason_codes)

    async def _persist_stream_block(
        *,
        severity: str,
        reason_codes: tuple[str, ...],
        masked_excerpt: str | None,
    ) -> None:
        actor = (
            f"user:{principal.user_id}"
            if principal.user_id is not None
            else f"subject:{principal.subject}"
        )
        async with tenant_session_scope(
            state.session_factory,
            tenant_id=principal.tenant_id,
            principal=principal,
        ) as ev_session:
            await GuardrailEventRepository.record_event(
                ev_session,
                layer="L5",
                action="block",
                severity=severity,
                reason_codes=reason_codes,
                masked_excerpt=masked_excerpt,
                policy_version=active_policy.version,
                request_id=req_id,
                conversation_id=conv_id,
            )
            await AuditLogRepository.append_event(
                ev_session,
                actor=actor,
                action="guardrail.blocked",
                resource=f"conversation:{conv_id}",
                trace_id=req_id,
                metadata={
                    "layer": "L5",
                    "severity": severity,
                    "reason_codes": list(reason_codes),
                    "policy_version": active_policy.version,
                    "stream": True,
                },
            )

    async def _sse_generator() -> AsyncIterator[str]:
        yield _serialize_sse(
            "stage",
            {"conversation_id": str(conv_id), "verdicts": _verdict_dicts(pre_verdicts)},
        )

        async with (
            state.wfq_scheduler.schedule(
                tenant_id=principal.tenant_id,
                weight=quota.wfq_weight,
                cost=1,
                tenant_max_concurrency=quota.concurrent_llm_limit,
            ),
            state.llm_bulkhead.acquire(),
        ):
            upstream = state.llm_router.stream(llm_request, tenant_plan=ctx.tenant_plan)
            holdback = state.guardrail_engine.create_streaming_holdback(
                system_prompt=system_prompt_text,
                own_system_canary=own_canary,
                canary_index=canary_index,
                policy=active_policy,
                layer_override=ctx.guardrail_layers,
                known_vault_tokens=tuple(token_mappings.keys()),
                tenant_deny_list=ctx.tenant_deny_list,
            )
            collected: list[str] = []
            emitted_parts: list[str] = []
            tokens_in = 0
            tokens_out = 0
            tokens_cached = 0
            estimated = False
            provider_name: str | None = None
            model_name: str | None = None
            fallback_used = False
            reveal_buf = ""
            hold_len = max((len(tok) for tok in token_mappings), default=0) if can_reveal else 0

            def _detok_or_passthrough(chunk_txt: str) -> str:
                if can_reveal and token_mappings:
                    replaced, _ = state.pii_engine.apply_detokenization(chunk_txt, token_mappings)
                    return replaced
                return chunk_txt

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
                        hold_res = await holdback.feed(chunk.delta)
                        if hold_res.blocked:
                            metrics = getattr(state, "metrics", None)
                            if metrics is not None:
                                reason = (
                                    hold_res.reason_codes[0]
                                    if hold_res.reason_codes
                                    else "stream_block"
                                )
                                metrics.record_guardrail_block(
                                    tenant_id=principal.tenant_id,
                                    layer="L5",
                                    reason_code=reason,
                                )
                            if hold_res.verdict is not None and hold_res.verdict.alert_critical:
                                state.guardrail_engine.record_critical_alert(
                                    foreign_canary=hold_res.verdict.foreign_canary_detected,
                                    reason_codes=hold_res.reason_codes,
                                )
                                if metrics is not None:
                                    metrics.canary_leak_total.inc()
                            await _persist_stream_block(
                                severity=(
                                    hold_res.verdict.severity
                                    if hold_res.verdict is not None
                                    else "critical"
                                ),
                                reason_codes=hold_res.reason_codes,
                                masked_excerpt=(
                                    hold_res.verdict.masked_excerpt
                                    if hold_res.verdict is not None
                                    else "stream_blocked"
                                ),
                            )
                            yield _serialize_sse(
                                "error",
                                {
                                    "code": ErrorCode.GUARDRAIL_BLOCKED,
                                    "severity": (
                                        hold_res.verdict.severity
                                        if hold_res.verdict is not None
                                        else "critical"
                                    ),
                                    "reason_codes": list(hold_res.reason_codes),
                                    "detail": "Stream terminated by output security guardrails.",
                                },
                            )
                            return

                        safe_delta = hold_res.emit_text
                        if safe_delta:
                            if can_reveal and token_mappings and hold_len > 0:
                                reveal_buf += safe_delta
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
                                        emitted_parts.append(emit_delta)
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
                                emitted_parts.append(safe_delta)
                                yield _serialize_sse(
                                    "token",
                                    {
                                        "delta": safe_delta,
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
        tail_hold = await holdback.finalize(full_text)
        if tail_hold.blocked:
            metrics = getattr(state, "metrics", None)
            if metrics is not None:
                reason = (
                    tail_hold.reason_codes[0] if tail_hold.reason_codes else "stream_tail_block"
                )
                metrics.record_guardrail_block(
                    tenant_id=principal.tenant_id,
                    layer="L5",
                    reason_code=reason,
                )
            if tail_hold.verdict is not None and tail_hold.verdict.alert_critical:
                state.guardrail_engine.record_critical_alert(
                    foreign_canary=tail_hold.verdict.foreign_canary_detected,
                    reason_codes=tail_hold.reason_codes,
                )
                if metrics is not None:
                    metrics.canary_leak_total.inc()
            await _persist_stream_block(
                severity=(
                    tail_hold.verdict.severity if tail_hold.verdict is not None else "critical"
                ),
                reason_codes=tail_hold.reason_codes,
                masked_excerpt=(
                    tail_hold.verdict.masked_excerpt
                    if tail_hold.verdict is not None
                    else "stream_tail_blocked"
                ),
            )
            yield _serialize_sse(
                "error",
                {
                    "code": ErrorCode.GUARDRAIL_BLOCKED,
                    "severity": (
                        tail_hold.verdict.severity if tail_hold.verdict is not None else "critical"
                    ),
                    "reason_codes": list(tail_hold.reason_codes),
                    "detail": "Stream terminated by output security guardrails.",
                },
            )
            return

        sanitized_full = "".join(emitted_parts) + _detok_or_passthrough(
            reveal_buf + tail_hold.emit_text
        )
        post_guard_input = (
            tail_hold.verdict.sanitized_text
            if tail_hold.verdict is not None and tail_hold.verdict.sanitized_text
            else full_text
        )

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
                conversation=ctx.conversation,
                query=ctx.query,
                model_alias=ctx.model_alias,
                requested_model_alias=ctx.requested_model_alias,
                budget_degraded=ctx.budget_degraded,
                stream=True,
                format_preserving_pii=use_format_preserving,
                tenant_deny_list=ctx.tenant_deny_list,
                guardrail_layers=ctx.guardrail_layers,
                guardrail_policy=active_policy,
                canary_index=canary_index,
                guardrail_reason_codes=list(
                    dict.fromkeys([*pre_reasons, *holdback.accumulated_reasons])
                ),
                masked_query=ctx.masked_query,
                pii_entity_counts=dict(ctx.pii_entity_counts),
                pii_token_mappings=token_mappings,
                prompt=ctx.prompt,
                system_canary=own_canary,
                masked_response_text=post_guard_input,
                response_text=post_guard_input,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                tokens_cached=tokens_cached,
                estimated_usage=estimated,
                provider=provider_name,
                model=model_name,
                fallback_used=fallback_used,
                verdicts=list(pre_verdicts),
            )
            try:
                await run_stages(post_ctx, default_post_stream_stages())
            except AegisError as exc:
                yield _serialize_sse(
                    "error",
                    {
                        "code": exc.code,
                        "detail": exc.detail,
                        "reason_codes": exc.reason_codes or [],
                    },
                )
                return
            msg_id = post_ctx.assistant_message_id
            all_verdicts = post_ctx.verdicts
            final_answer = post_ctx.response_text
            combined_reasons = list(dict.fromkeys(post_ctx.guardrail_reason_codes))

        if reveal_buf or tail_hold.emit_text:
            already_emitted = "".join(emitted_parts)
            tail_delta = (
                final_answer[len(already_emitted) :]
                if final_answer.startswith(already_emitted)
                else _detok_or_passthrough(reveal_buf + tail_hold.emit_text)
            )
            if tail_delta:
                yield _serialize_sse(
                    "token",
                    {
                        "delta": tail_delta,
                        "provider": provider_name,
                        "model": model_name,
                        "fallback_used": fallback_used,
                    },
                )
        elif not sanitized_full and final_answer:
            yield _serialize_sse(
                "token",
                {
                    "delta": final_answer,
                    "provider": provider_name,
                    "model": model_name,
                    "fallback_used": fallback_used,
                },
            )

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
                "reason_codes": combined_reasons,
                "budget_degraded": ctx.budget_degraded,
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
