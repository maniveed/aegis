"""12-stage request pipeline stages (stages 1-4, 7-9, 11-12 live; 5, 6, 10 stubs)."""

from collections.abc import Sequence
from typing import Literal

from aegis.core.errors import AegisError, ErrorCode
from aegis.core.rbac import Permission
from aegis.core.tenancy import tenant_session_scope
from aegis.db.repositories import (
    AuditLogRepository,
    CanaryRepository,
    ConversationRepository,
    GuardrailEventRepository,
    MessageRepository,
)
from aegis.guard.contracts import GuardrailError, GuardSeverity
from aegis.guard.output_guard import extract_canary_candidate_hashes
from aegis.guard.policy_service import parse_policy_yaml
from aegis.llm.types import AllProvidersUnavailableError, LLMRequest
from aegis.pipeline.contracts import PipelineContext
from aegis.privacy.service import PiiDetectorError
from aegis.rag.prompt_builder import build_rag_prompt
from aegis.rag.retriever import RetrievedChunk, hybrid_retrieve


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


def _actor_label(ctx: PipelineContext) -> str:
    if ctx.principal.user_id is not None:
        return f"user:{ctx.principal.user_id}"
    if ctx.principal.api_key_id is not None:
        return f"api_key:{ctx.principal.api_key_id}"
    return f"subject:{ctx.principal.subject}"


async def _persist_guardrail_block(
    ctx: PipelineContext,
    *,
    layer: str,
    severity: GuardSeverity,
    reason_codes: Sequence[str],
    classifier_score: float | None,
    masked_excerpt: str | None,
    policy_version: int,
) -> None:
    """Commit blocked guardrail event + audit entry independently of rolled-back request tx."""
    async with tenant_session_scope(
        ctx.state.session_factory,
        tenant_id=ctx.tenant_context.tenant_id,
        principal=ctx.principal,
    ) as ev_session:
        existing_conv = await ConversationRepository.get_conversation(
            ev_session,
            ctx.conversation.id,
        )
        conv_id = existing_conv.id if existing_conv is not None else None
        await GuardrailEventRepository.record_event(
            ev_session,
            layer=layer,
            action="block",
            severity=severity,
            reason_codes=reason_codes,
            masked_excerpt=masked_excerpt,
            policy_version=policy_version,
            request_id=ctx.request_id,
            conversation_id=conv_id,
            classifier_score=classifier_score,
        )
        await AuditLogRepository.append_event(
            ev_session,
            actor=_actor_label(ctx),
            action="guardrail.blocked",
            resource=f"conversation:{ctx.conversation.id}",
            trace_id=ctx.request_id,
            metadata={
                "layer": layer,
                "severity": severity,
                "reason_codes": list(reason_codes),
                "policy_version": policy_version,
            },
        )


class InputGuardStage:
    """Stage 6: evaluate L0 normalizer, L1 YAML rules, and L2 ONNX classifier against input."""

    stage_num = 6
    name = "input_guard"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Load tenant signed policy, score user input across L0-L2, and block injections."""
        guardrail_engine = ctx.state.guardrail_engine
        try:
            policy = await guardrail_engine.policy_service.get_active_policy(ctx.session)
        except GuardrailError as exc:
            await _persist_guardrail_block(
                ctx,
                layer="POLICY",
                severity="critical",
                reason_codes=("policy.signature_invalid",),
                classifier_score=None,
                masked_excerpt="policy_verification_failed",
                policy_version=1,
            )
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Guardrail policy unavailable",
                detail="Request refused because active guardrail policy could not be verified.",
                reason_codes=("policy.signature_invalid",),
            ) from exc

        ctx.guardrail_policy = policy
        try:
            verdict = await guardrail_engine.evaluate_input(
                ctx.query,
                policy=policy,
                layer_override=ctx.guardrail_layers,
                tenant_deny_list=ctx.tenant_deny_list,
            )
        except GuardrailError as exc:
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Input guardrail unavailable",
                detail="Request refused because prompt-injection classifier failed safely.",
                reason_codes=("l2.classifier_unavailable",),
            ) from exc

        ctx.guardrail_layer_timings.extend(verdict.layers)
        ctx.guardrail_reason_codes.extend(verdict.reason_codes)
        if verdict.action == "block":
            await _persist_guardrail_block(
                ctx,
                layer=verdict.triggering_layer,
                severity=verdict.severity,
                reason_codes=verdict.reason_codes,
                classifier_score=verdict.classifier_score,
                masked_excerpt=verdict.masked_excerpt,
                policy_version=policy.version,
            )
            raise AegisError(
                status_code=422,
                code=ErrorCode.GUARDRAIL_BLOCKED,
                title="Prompt blocked by guardrails",
                detail="Input violated active security guardrails.",
                reason_codes=verdict.reason_codes,
            )

        if verdict.action == "flag":
            await GuardrailEventRepository.record_event(
                ctx.session,
                layer=verdict.triggering_layer,
                action="flag",
                severity=verdict.severity,
                reason_codes=verdict.reason_codes,
                masked_excerpt=verdict.masked_excerpt,
                policy_version=policy.version,
                request_id=ctx.request_id,
                conversation_id=ctx.conversation.id,
                classifier_score=verdict.classifier_score,
            )

        return "ok"


class PiiTokenizeStage:
    """Stage 7: normalize, detect PII across channels, persist vault tokens, fail closed."""

    stage_num = 7
    name = "pii_tokenize"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Mask prompt text via Presidio + vault before any embedding or LLM call runs."""
        pii_engine = ctx.state.pii_engine
        if pii_engine is None:  # pragma: no cover - defensive runtime guard
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Sensitive data protection unavailable",
                detail="Request refused because sensitive-data inspection is unavailable.",
            )

        try:
            batch = await pii_engine.tokenize_with_vault(
                ctx.session,
                ctx.state.key_provider,
                scope_type="conversation",
                scope_id=ctx.conversation.id,
                texts=[ctx.query],
                ttl_seconds=ctx.state.settings.pii_vault_ttl_seconds,
                tenant_deny_list=ctx.tenant_deny_list,
                format_preserving=ctx.format_preserving_pii,
                conversation_id=ctx.conversation.id,
            )
        except PiiDetectorError as exc:
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Sensitive data protection unavailable",
                detail="Request refused because sensitive-data inspection failed safely.",
            ) from exc

        ctx.masked_query = batch.masked_texts[0]
        ctx.pii_entity_counts = dict(batch.entity_counts)
        ctx.pii_token_mappings = dict(batch.token_mappings)
        return "ok"


class RetrieveAndSpotlightStage:
    """Stage 8: load masked history + canary + RRF hybrid chunks and spotlight untrusted data."""

    stage_num = 8
    name = "retrieve_and_spotlight"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Assemble spotlighted RAG prompt from masked content and persist user turn."""
        kp = ctx.state.key_provider
        router = ctx.state.llm_router
        pii_engine = ctx.state.pii_engine

        # Never feed raw unmasked turns from previous messages back into an LLM prompt.
        past_turns, _ = await MessageRepository.list_messages_for_caller(
            ctx.session,
            kp,
            conversation_id=ctx.conversation.id,
            reveal_pii=False,
            limit=20,
        )
        raw_history = [(msg.role, text) for msg, text in past_turns]
        safe_history: list[tuple[str, str]] = []
        if raw_history:
            try:
                masked_hist = await pii_engine.tokenize_with_vault(
                    ctx.session,
                    kp,
                    scope_type="conversation",
                    scope_id=ctx.conversation.id,
                    texts=[txt for _, txt in raw_history],
                    ttl_seconds=ctx.state.settings.pii_vault_ttl_seconds,
                    tenant_deny_list=ctx.tenant_deny_list,
                    format_preserving=ctx.format_preserving_pii,
                    conversation_id=ctx.conversation.id,
                )
            except PiiDetectorError as exc:
                raise AegisError(
                    status_code=503,
                    code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                    title="Sensitive data protection unavailable",
                    detail="Request refused because history PII inspection failed safely.",
                ) from exc
            ctx.pii_token_mappings.update(masked_hist.token_mappings)
            safe_history = [
                (role, masked_txt)
                for (role, _), masked_txt in zip(raw_history, masked_hist.masked_texts, strict=True)
            ]
        ctx.history = safe_history
        ctx.system_canary = await CanaryRepository.get_or_create_prompt_canary(ctx.session, kp)
        ctx.canary_index = await CanaryRepository.get_canary_hash_index(ctx.session)

        query_for_model = ctx.masked_query or ctx.query
        retrieved = await hybrid_retrieve(
            ctx.session,
            kp,
            router,
            query=query_for_model,
            top_k=ctx.top_k,
        )
        safe_retrieved: list[RetrievedChunk] = []
        if retrieved:
            to_mask: list[str] = []
            for item in retrieved:
                to_mask.append(item.document_title)
                to_mask.append(item.text)
            try:
                masked_ctx = await pii_engine.tokenize_with_vault(
                    ctx.session,
                    kp,
                    scope_type="conversation",
                    scope_id=ctx.conversation.id,
                    texts=to_mask,
                    ttl_seconds=ctx.state.settings.pii_vault_ttl_seconds,
                    tenant_deny_list=ctx.tenant_deny_list,
                    format_preserving=ctx.format_preserving_pii,
                    conversation_id=ctx.conversation.id,
                )
            except PiiDetectorError as exc:
                raise AegisError(
                    status_code=503,
                    code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                    title="Sensitive data protection unavailable",
                    detail="Request refused because context PII inspection failed safely.",
                ) from exc
            ctx.pii_token_mappings.update(masked_ctx.token_mappings)
            for idx, item in enumerate(retrieved):
                safe_title = masked_ctx.masked_texts[idx * 2]
                safe_text = masked_ctx.masked_texts[idx * 2 + 1]
                safe_retrieved.append(
                    RetrievedChunk(
                        document_id=item.document_id,
                        document_title=safe_title,
                        chunk_id=item.chunk_id,
                        chunk_index=item.chunk_index,
                        rrf_score=item.rrf_score,
                        text=safe_text,
                    )
                )
        ctx.retrieved = safe_retrieved

        active_policy = ctx.guardrail_policy
        if active_policy is None:
            active_policy = parse_policy_yaml("version: 1")
            ctx.guardrail_policy = active_policy
        switches = active_policy.to_layer_switches(
            ctx.guardrail_layers or ctx.state.guardrail_engine.default_switches
        )
        prompt = build_rag_prompt(
            query=query_for_model,
            retrieved=ctx.retrieved,
            history=ctx.history,
            system_canary=ctx.system_canary,
            spotlight_enabled=switches.l3_spotlighting,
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

        # Persist both encrypted original and masked copies so RBAC reveal works cleanly.
        user_msg = await MessageRepository.append_turn(
            ctx.session,
            kp,
            conversation_id=ctx.conversation.id,
            role="user",
            content=ctx.query,
            masked_content=query_for_model,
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

        ctx.masked_response_text = res.text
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


class OutputGuardStage:
    """Stage 10: enforce L5 canary tripwire, prompt leak check, image/URL strip, and PII re-scan."""

    stage_num = 10
    name = "output_guard"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Run L5 output guard over assistant output, blocking canaries and stripping exfil."""
        guardrail_engine = ctx.state.guardrail_engine
        policy = ctx.guardrail_policy
        if policy is None:
            policy = await guardrail_engine.policy_service.get_active_policy(ctx.session)
            ctx.guardrail_policy = policy

        live_index = dict(ctx.canary_index)
        candidate_hashes = extract_canary_candidate_hashes(ctx.response_text)
        if candidate_hashes:
            db_hits = await CanaryRepository.check_output_canary_hashes(
                ctx.session,
                hashes=candidate_hashes,
            )
            for token_hash, is_foreign, planted_in in db_hits:
                live_index[token_hash] = (is_foreign, planted_in)

        verdict = await guardrail_engine.evaluate_output(
            output_text=ctx.response_text,
            system_prompt=ctx.prompt.system_prompt if ctx.prompt is not None else None,
            own_system_canary=ctx.system_canary,
            canary_index=live_index,
            policy=policy,
            layer_override=ctx.guardrail_layers,
            known_vault_tokens=tuple(ctx.pii_token_mappings.keys()),
            tenant_deny_list=ctx.tenant_deny_list,
            run_pii_rescan=True,
        )
        ctx.guardrail_layer_timings.extend(verdict.layers)
        ctx.guardrail_reason_codes.extend(verdict.reason_codes)

        if verdict.action == "block":
            ctx.response_text = ""
            ctx.masked_response_text = ""
            await _persist_guardrail_block(
                ctx,
                layer="L5",
                severity=verdict.severity,
                reason_codes=verdict.reason_codes,
                classifier_score=None,
                masked_excerpt=verdict.masked_excerpt,
                policy_version=policy.version,
            )
            raise AegisError(
                status_code=422,
                code=ErrorCode.GUARDRAIL_BLOCKED,
                title="Response blocked by guardrails",
                detail="Generated output violated output security guardrails.",
                reason_codes=verdict.reason_codes,
            )

        if verdict.action == "redact":
            ctx.response_text = verdict.sanitized_text
            ctx.masked_response_text = verdict.sanitized_text
            await GuardrailEventRepository.record_event(
                ctx.session,
                layer="L5",
                action="redact",
                severity=verdict.severity,
                reason_codes=verdict.reason_codes,
                masked_excerpt=verdict.masked_excerpt,
                policy_version=policy.version,
                request_id=ctx.request_id,
                conversation_id=ctx.conversation.id,
            )
            await AuditLogRepository.append_event(
                ctx.session,
                actor=_actor_label(ctx),
                action="guardrail.redacted",
                resource=f"conversation:{ctx.conversation.id}",
                trace_id=ctx.request_id,
                metadata={
                    "layer": "L5",
                    "reason_codes": list(verdict.reason_codes),
                    "policy_version": policy.version,
                },
            )
        return "ok"


class DetokenizeStage:
    """Stage 11: re-scan model output for unvaulted PII and detokenize only with pii:reveal."""

    stage_num = 11
    name = "detokenize"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Enforce output PII redaction and audited policy-gated vault detokenization."""
        pii_engine = ctx.state.pii_engine
        kp = ctx.state.key_provider

        try:
            safe_masked, redacted_counts = await pii_engine.redact_unvaulted_output(
                ctx.response_text,
                known_tokens=list(ctx.pii_token_mappings.keys()),
                tenant_deny_list=ctx.tenant_deny_list,
            )
        except PiiDetectorError as exc:
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Sensitive data protection unavailable",
                detail="Request refused because output PII re-scan failed safely.",
            ) from exc

        ctx.masked_response_text = safe_masked
        if redacted_counts:
            await AuditLogRepository.append_event(
                ctx.session,
                actor=_actor_label(ctx),
                action="pii.output_redacted",
                resource=f"conversation:{ctx.conversation.id}",
                trace_id=ctx.request_id,
                metadata={"entity_counts": redacted_counts},
            )

        can_reveal = Permission.PII_REVEAL in ctx.principal.effective_permissions
        if can_reveal:
            detokenized, replacements = await pii_engine.detokenize_from_vault(
                ctx.session,
                kp,
                scope_type="conversation",
                scope_id=ctx.conversation.id,
                text=safe_masked,
            )
            ctx.response_text = detokenized
            ctx.pii_revealed_count = replacements
            if replacements > 0:
                await AuditLogRepository.append_event(
                    ctx.session,
                    actor=_actor_label(ctx),
                    action="pii.reveal",
                    resource=f"conversation:{ctx.conversation.id}",
                    trace_id=ctx.request_id,
                    metadata={
                        "replacements": replacements,
                        "scope": "chat_response",
                    },
                )
        else:
            ctx.response_text = safe_masked
            ctx.pii_revealed_count = 0
        return "ok"


class MeterAuditEmitStage:
    """Stage 12: persist encrypted assistant turn, masked copy, citations, and usage counters."""

    stage_num = 12
    name = "meter_audit_emit"

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Persist assistant response and token counts atomically inside TenantContext."""
        kp = ctx.state.key_provider
        citations = ctx.prompt.citations if ctx.prompt is not None else ()
        masked_copy = ctx.masked_response_text or ctx.response_text
        raw_content, _ = await ctx.state.pii_engine.detokenize_from_vault(
            ctx.session,
            kp,
            scope_type="conversation",
            scope_id=ctx.conversation.id,
            text=masked_copy,
        )
        assistant_msg = await MessageRepository.append_turn(
            ctx.session,
            kp,
            conversation_id=ctx.conversation.id,
            role="assistant",
            content=raw_content,
            masked_content=masked_copy,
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
