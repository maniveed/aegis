"""Pipeline runner orchestrating stages 1..12 sequentially for sync and streaming chat."""

import time
from collections.abc import Sequence

from aegis.core.errors import AegisError
from aegis.core.telemetry import start_safe_span
from aegis.pipeline.contracts import PipelineContext, PipelineStage, StageVerdict
from aegis.pipeline.stages import (
    AuthenticateStage,
    AuthorizeStage,
    DetokenizeStage,
    InputGuardStage,
    LLMRouteAndCallStage,
    MeterAuditEmitStage,
    OutputGuardStage,
    PiiTokenizeStage,
    RateBudgetGateStage,
    RequestIdentityStage,
    RetrieveAndSpotlightStage,
    TenantContextStage,
)


def default_pre_stream_stages() -> tuple[PipelineStage, ...]:
    """Return ordered stages 1..8 executed before streaming LLM output."""
    return (
        RequestIdentityStage(),
        AuthenticateStage(),
        TenantContextStage(),
        AuthorizeStage(),
        RateBudgetGateStage(),
        InputGuardStage(),
        PiiTokenizeStage(),
        RetrieveAndSpotlightStage(),
    )


def default_post_stream_stages() -> tuple[PipelineStage, ...]:
    """Return ordered stages 10..12 executed after LLM generation completes."""
    return (
        OutputGuardStage(),
        DetokenizeStage(),
        MeterAuditEmitStage(),
    )


def default_full_stages() -> tuple[PipelineStage, ...]:
    """Return full 1..12 stage sequence for synchronous completions."""
    return (
        *default_pre_stream_stages(),
        LLMRouteAndCallStage(),
        *default_post_stream_stages(),
    )


async def run_stages(
    ctx: PipelineContext,
    stages: Sequence[PipelineStage],
) -> None:
    """Execute stages sequentially with OTel child spans, live events, and safe verdicts."""
    tenant_id = ctx.tenant_context.tenant_id
    event_bus = getattr(ctx.state, "event_bus", None)
    metrics = getattr(ctx.state, "metrics", None)

    for stage in stages:
        with start_safe_span(
            f"stage.{stage.name}",
            attributes={
                "stage.num": stage.stage_num,
                "stage.name": stage.name,
                "tenant.id": str(tenant_id),
                "request.id": ctx.request_id or "",
            },
        ) as span:
            if event_bus is not None:
                await event_bus.publish(
                    tenant_id=tenant_id,
                    event_type="stage_entered",
                    stage=stage.stage_num,
                    stage_name=stage.name,
                    request_id=ctx.request_id,
                )
            start = time.perf_counter()
            try:
                outcome = await stage.execute(ctx)
            except AegisError as exc:
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                span.set_attribute("stage.outcome", "error")
                span.set_attribute("error.code", exc.code)
                span.set_attribute("duration_ms", round(elapsed_ms, 2))
                if event_bus is not None:
                    await event_bus.publish(
                        tenant_id=tenant_id,
                        event_type="stage_exited",
                        stage=stage.stage_num,
                        stage_name=stage.name,
                        outcome=exc.code,
                        duration_ms=max(1, int(elapsed_ms)),
                        budget_degraded=ctx.budget_degraded,
                        request_id=ctx.request_id,
                    )
                raise

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            span.set_attribute("stage.outcome", outcome)
            span.set_attribute("duration_ms", round(elapsed_ms, 2))

            if stage.name == "rate_budget_gate":
                span.set_attribute("budget.degraded", ctx.budget_degraded)
                span.set_attribute("model.alias", ctx.model_alias)
            elif stage.name == "pii_tokenize":
                span.set_attribute("pii.entities", sum(ctx.pii_entity_counts.values()))
                if ctx.pii_entity_counts:
                    span.set_attribute(
                        "pii.kinds",
                        ",".join(sorted(ctx.pii_entity_counts.keys())),
                    )
            elif stage.name == "retrieve_and_spotlight":
                span.set_attribute("chunks.count", len(ctx.retrieved))
            elif stage.name == "llm_route_and_call":
                span.set_attribute("llm.provider", ctx.provider or "")
                span.set_attribute("llm.model", ctx.model or "")
                span.set_attribute("tokens.in", ctx.tokens_in)
                span.set_attribute("tokens.out", ctx.tokens_out)
                span.set_attribute("tokens.cached", ctx.tokens_cached)
                span.set_attribute("fallback_used", ctx.fallback_used)

            ctx.verdicts.append(
                StageVerdict(
                    stage=stage.stage_num,
                    name=stage.name,
                    outcome=outcome,
                    duration_ms=elapsed_ms,
                )
            )
            if event_bus is not None:
                emit_tokens = stage.name in {"llm_route_and_call", "meter_audit_emit"}
                await event_bus.publish(
                    tenant_id=tenant_id,
                    event_type="stage_exited",
                    stage=stage.stage_num,
                    stage_name=stage.name,
                    outcome=outcome,
                    duration_ms=max(1, int(elapsed_ms)),
                    tokens_in=ctx.tokens_in if emit_tokens else None,
                    tokens_out=ctx.tokens_out if emit_tokens else None,
                    budget_degraded=ctx.budget_degraded,
                    request_id=ctx.request_id,
                )

            if stage.name == "meter_audit_emit" and metrics is not None:
                non_llm_ms = sum(
                    v.duration_ms for v in ctx.verdicts if v.name != "llm_route_and_call"
                )
                metrics.record_chat_pipeline(
                    outcome="ok",
                    duration_seconds=max(0.0, non_llm_ms / 1000.0),
                )

            if outcome == "blocked":
                break
