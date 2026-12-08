"""Shared stage interfaces, execution context, and verdict telemetry contracts."""

from dataclasses import dataclass, field
from typing import Literal, Protocol
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.auth import Principal
from aegis.core.rbac import Permission
from aegis.core.state import AppState
from aegis.core.tenancy import TenantContext
from aegis.db.models import Conversation
from aegis.guard.contracts import GuardrailLayerSwitch, LayerTiming, TenantGuardrailPolicy
from aegis.llm.types import LLMRequest
from aegis.rag.prompt_builder import SpotlightedPrompt
from aegis.rag.retriever import RetrievedChunk


@dataclass(frozen=True, slots=True)
class StageVerdict:
    """Content-free per-stage execution outcome and duration telemetry."""

    stage: int
    name: str
    outcome: Literal["ok", "pass_stub", "blocked"]
    duration_ms: float


@dataclass(slots=True)
class PipelineContext:
    """Mutable per-request pipeline execution state carrying no secrets in verdicts."""

    request_id: str | None
    principal: Principal
    tenant_context: TenantContext
    required_permission: Permission
    session: AsyncSession
    state: AppState
    conversation: Conversation
    query: str
    tenant_plan: str = "standard"
    model_alias: str = "fast"
    max_tokens: int = 1024
    temperature: float = 0.2
    top_k: int = 6
    stream: bool = False
    mock_behavior: Literal["echo", "scripted", "vulnerable"] | None = None
    format_preserving_pii: bool = False
    tenant_deny_list: tuple[str, ...] = ()
    guardrail_layers: GuardrailLayerSwitch | None = None
    rate_limit_checked: bool = False
    wfq_scheduled: bool = False
    wfq_weight: int = 100
    concurrent_llm_limit: int = 8

    # Outputs populated as request traverses stages 6..12.
    guardrail_policy: TenantGuardrailPolicy | None = None
    canary_index: dict[str, tuple[bool, str]] = field(default_factory=dict)
    guardrail_reason_codes: list[str] = field(default_factory=list)
    guardrail_layer_timings: list[LayerTiming] = field(default_factory=list)
    masked_query: str = ""
    pii_entity_counts: dict[str, int] = field(default_factory=dict)
    pii_token_mappings: dict[str, str] = field(default_factory=dict)
    history: list[tuple[str, str]] = field(default_factory=list)
    system_canary: str | None = None
    retrieved: list[RetrievedChunk] = field(default_factory=list)
    prompt: SpotlightedPrompt | None = None
    llm_request: LLMRequest | None = None

    masked_response_text: str = ""
    response_text: str = ""
    pii_revealed_count: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    tokens_cached: int = 0
    estimated_usage: bool = False
    provider: str | None = None
    model: str | None = None
    provider_request_id: str | None = None
    fallback_used: bool = False
    budget_degraded: bool = False
    requested_model_alias: str | None = None

    user_message_id: UUID | None = None
    assistant_message_id: UUID | None = None
    verdicts: list[StageVerdict] = field(default_factory=list)


class PipelineStage(Protocol):
    """Interface implemented by every stage (1..12) in the AEGIS request pipeline."""

    stage_num: int
    name: str

    async def execute(self, ctx: PipelineContext) -> Literal["ok", "pass_stub", "blocked"]:
        """Execute this pipeline stage against ctx and return its metadata outcome."""
