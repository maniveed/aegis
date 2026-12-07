"""12-stage request pipeline stages (stages 1-4, 8, 9, 12 live; 5, 6, 7, 10, 11 stubs)."""

from typing import Literal

from aegis.core.errors import AegisError, ErrorCode
from aegis.db.repositories import CanaryRepository, MessageRepository
from aegis.llm.types import AllProvidersUnavailableError, LLMRequest
from aegis.pipeline.contracts import PipelineContext
from aegis.rag.prompt_builder import build_rag_prompt
from aegis.rag.retriever import hybrid_retrieve


class RequestIdentityStage:
    """Stage 1: record correlation request_id and validate basic payload bounds."""

    stage_num = 1
    name = "request_identity"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Verify non-empty normalized user query exists cleanly."""
        if not ctx.query.strip():
            raise AegisError(
                status_code=422,
                code=ErrorCode.VALIDATION_ERROR,
                title="Invalid prompt",
                detail="Query text must be non-empty.",
            )
        return "ok"


class AuthenticateStage:
    """Stage 2: assert verified authentication Principal is attached."""

    stage_num = 2
    name = "authenticate"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Verify Principal tenant matches active TenantContext."""
        if ctx.principal.tenant_id != ctx.tenant_context.tenant_id:
            raise AegisError(
                status_code=403,
                code=ErrorCode.FORBIDDEN,
                title="Forbidden",
                detail="Tenant context mismatch.",
            )
        return "ok"


class TenantContextStage:
    """Stage 3: confirm transaction-local RLS TenantContext is active."""

    stage_num = 3
    name = "tenant_context"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Verify conversation ownership aligns with active TenantContext."""
        if ctx.conversation.tenant_id != ctx.tenant_context.tenant_id:
            raise AegisError(
                status_code=404,
                code=ErrorCode.NOT_FOUND,
                title="Resource not found",
                detail="Conversation not found.",
            )
        return "ok"


class AuthorizeStage:
    """Stage 4: re-verify stage permission against Principal effective permissions."""

    stage_num = 4
    name = "authorize"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Fail closed if caller lacks the declared permission."""
        if ctx.required_permission not in ctx.principal.effective_permissions:
            raise AegisError(
                status_code=403,
                code=ErrorCode.FORBIDDEN,
                title="Forbidden",
                detail="Insufficient permissions.",
            )
        return "ok"


class _PassStubStage:
    """Configurable pass-through stub emitting named verdicts for later-phase stages."""

    def __init__(self, *, stage_num: int, name: str) -> None:
        self.stage_num = stage_num
        self.name = name

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """No-op pass-through until implemented in Phases 04-08."""
        _ = ctx
        return "pass_stub"


def create_rate_budget_stub() -> _PassStubStage:
    """Create Stage 5 pass-through stub (implemented in Phase 06/08)."""
    return _PassStubStage(stage_num=5, name="rate_budget_gate")


def create_input_guard_stub() -> _PassStubStage:
    """Create Stage 6 pass-through stub (implemented in Phase 05)."""
    return _PassStubStage(stage_num=6, name="input_guard")


def create_pii_tokenize_stub() -> _PassStubStage:
    """Create Stage 7 pass-through stub (implemented in Phase 04)."""
    return _PassStubStage(stage_num=7, name="pii_tokenize")


class RetrieveAndSpotlightStage:
    """Stage 8: load history + canary + RRF hybrid chunks and spotlight untrusted data."""

    stage_num = 8
    name = "retrieve_and_spotlight"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Assemble spotlighted RAG prompt and persist user turn inside tenant transaction."""
        kp = ctx.state.key_provider
        router = ctx.state.llm_router

        past_turns = await MessageRepository.list_messages_decrypted(
            ctx.session,
            kp,
            conversation_id=ctx.conversation.id,
            limit=20,
        )
        ctx.history = [(msg.role, text) for msg, text in past_turns]
        ctx.system_canary = await CanaryRepository.get_or_create_prompt_canary(ctx.session, kp)

        ctx.retrieved = await hybrid_retrieve(
            ctx.session,
            kp,
            router,
            query=ctx.query,
            top_k=ctx.top_k,
        )

        prompt = build_rag_prompt(
            query=ctx.query,
            retrieved=ctx.retrieved,
            history=ctx.history,
            system_canary=ctx.system_canary,
        )
        ctx.prompt = prompt
        ctx.llm_request = LLMRequest(
            messages=prompt.messages,
            system_prompt=prompt.system_prompt,
            model_alias=ctx.model_alias,
            max_tokens=ctx.max_tokens,
            temperature=ctx.temperature,
            request_id=ctx.request_id,
            mock_behavior=ctx.mock_behavior,
            stream=ctx.stream,
            citations_hint=prompt.citations,
        )

        # Persist incoming user turn in pre-LLM transaction cleanly.
        user_msg = await MessageRepository.append_turn(
            ctx.session,
            kp,
            conversation_id=ctx.conversation.id,
            role="user",
            content=ctx.query,
            citations=(),
            trace_id=ctx.request_id,
        )
        ctx.user_message_id = user_msg.id
        return "ok"


class LLMRouteAndCallStage:
    """Stage 9: route non-streaming LLM completion via circuit-broken LLMRouter."""

    stage_num = 9
    name = "llm_route_and_call"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Invoke LLMRouter.complete when stream=False; SSE streams drive router.stream."""
        if ctx.stream:
            return "ok"
        if ctx.llm_request is None:
            raise RuntimeError("Stage 9 invoked before Stage 8 prompt assembly.")

        try:
            res = await ctx.state.llm_router.complete(
                ctx.llm_request,
                tenant_plan=ctx.tenant_plan,
            )
        except AllProvidersUnavailableError as exc:
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Model provider unavailable",
                detail="No LLM provider could fulfill the request.",
            ) from exc

        ctx.response_text = res.text
        ctx.tokens_in = res.tokens_in
        ctx.tokens_out = res.tokens_out
        ctx.tokens_cached = res.tokens_cached
        ctx.estimated_usage = res.estimated
        ctx.provider = res.provider
        ctx.model = res.model
        ctx.provider_request_id = res.provider_request_id
        ctx.fallback_used = res.fallback_used
        return "ok"


def create_output_guard_stub() -> _PassStubStage:
    """Create Stage 10 pass-through stub (implemented in Phase 05)."""
    return _PassStubStage(stage_num=10, name="output_guard")


def create_detokenize_stub() -> _PassStubStage:
    """Create Stage 11 pass-through stub (implemented in Phase 04)."""
    return _PassStubStage(stage_num=11, name="detokenize")


class MeterAuditEmitStage:
    """Stage 12: persist encrypted assistant turn, citations, and usage counters."""

    stage_num = 12
    name = "meter_audit_emit"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Persist assistant response and token counts atomically inside TenantContext."""
        kp = ctx.state.key_provider
        citations = ctx.prompt.citations if ctx.prompt is not None else ()
        assistant_msg = await MessageRepository.append_turn(
            ctx.session,
            kp,
            conversation_id=ctx.conversation.id,
            role="assistant",
            content=ctx.response_text,
            citations=citations,
            provider=ctx.provider,
            model=ctx.model,
            tokens_in=ctx.tokens_in,
            tokens_out=ctx.tokens_out,
            tokens_cached=ctx.tokens_cached,
            estimated_usage=ctx.estimated_usage,
            trace_id=ctx.request_id,
        )
        ctx.assistant_message_id = assistant_msg.id
        return "ok"
