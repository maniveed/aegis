"""Pipeline runner orchestrating stages 1..12 sequentially for sync and streaming chat."""

import time
from collections.abc import Sequence

from aegis.pipeline.contracts import PipelineContext, PipelineStage, StageVerdict
from aegis.pipeline.stages import (
    AuthenticateStage,
    AuthorizeStage,
    LLMRouteAndCallStage,
    MeterAuditEmitStage,
    RequestIdentityStage,
    RetrieveAndSpotlightStage,
    TenantContextStage,
    create_detokenize_stub,
    create_input_guard_stub,
    create_output_guard_stub,
    create_pii_tokenize_stub,
    create_rate_budget_stub,
)


def default_pre_stream_stages() -> tuple[PipelineStage, ...]:
    """Return ordered stages 1..8 executed before streaming LLM output."""
    return (
        RequestIdentityStage(),
        AuthenticateStage(),
        TenantContextStage(),
        AuthorizeStage(),
        create_rate_budget_stub(),
        create_input_guard_stub(),
        create_pii_tokenize_stub(),
        RetrieveAndSpotlightStage(),
    )


def default_post_stream_stages() -> tuple[PipelineStage, ...]:
    """Return ordered stages 10..12 executed after LLM generation completes."""
    return (
        create_output_guard_stub(),
        create_detokenize_stub(),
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
    """Execute each stage in order and append timing-only StageVerdict records."""
    for stage in stages:
        start = time.perf_counter()
        outcome = await stage.execute(ctx)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        ctx.verdicts.append(
            StageVerdict(
                stage=stage.stage_num,
                name=stage.name,
                outcome=outcome,
                duration_ms=elapsed_ms,
            )
        )
        if outcome == "blocked":
            break
