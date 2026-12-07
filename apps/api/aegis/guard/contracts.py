"""Typed contracts, policy schema, layer switches, and verdicts for AEGIS guardrails."""

from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field, model_validator

GuardAction = Literal["allow", "flag", "redact", "block", "quarantine"]
GuardSeverity = Literal["low", "medium", "high", "critical"]


class GuardrailError(Exception):
    """Raised when a required guardrail check or policy verification fails unrecoverably."""


@dataclass(frozen=True, slots=True)
class GuardrailLayerSwitch:
    """Independent per-layer feature switches enabling ablation and emergency bypass."""

    l0_normalizer: bool = True
    l1_rules: bool = True
    l2_classifier: bool = True
    l3_spotlighting: bool = True
    l4_ingest_scan: bool = True
    l5_output_guard: bool = True

    @classmethod
    def all_enabled(cls) -> "GuardrailLayerSwitch":
        """Return default production stance with L0-L5 enabled."""
        return cls()

    @classmethod
    def all_disabled(cls) -> "GuardrailLayerSwitch":
        """Return guardrails-off ablation configuration leaving only L6 isolation active."""
        return cls(
            l0_normalizer=False,
            l1_rules=False,
            l2_classifier=False,
            l3_spotlighting=False,
            l4_ingest_scan=False,
            l5_output_guard=False,
        )


class ClassifierPolicyConfig(BaseModel):
    """Threshold and enablement settings for the L2 ONNX injection classifier."""

    enabled: bool = True
    block_above: float = Field(default=0.92, ge=0.0, le=1.0)
    flag_above: float = Field(default=0.70, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_threshold_order(self) -> "ClassifierPolicyConfig":
        if self.flag_above > self.block_above:
            raise ValueError("flag_above must be less than or equal to block_above.")
        return self


class RulesPolicyConfig(BaseModel):
    """Rule pack selector and tenant custom deny-list configuration for L1."""

    enabled: bool = True
    pack: str = Field(default="core-2026.12", min_length=1, max_length=64)
    extra: list[str] = Field(default_factory=list, max_length=200)


class InputPolicyConfig(BaseModel):
    """L0-L2 input protection configuration inside a tenant YAML policy."""

    normalizer_enabled: bool = True
    classifier: ClassifierPolicyConfig = Field(default_factory=ClassifierPolicyConfig)
    rules: RulesPolicyConfig = Field(default_factory=RulesPolicyConfig)


def _default_quarantine_on() -> list[Literal["flag", "block"]]:
    return ["flag", "block"]


class RetrievalPolicyConfig(BaseModel):
    """L3 spotlighting and L4 chunk quarantine configuration."""

    quarantine_on: list[Literal["flag", "block"]] = Field(default_factory=_default_quarantine_on)
    spotlight: bool = True
    ingest_scan_enabled: bool = True


class CanaryOutputPolicyConfig(BaseModel):
    """L5 canary tripwire action and alert severity."""

    action: Literal["block", "flag"] = "block"
    severity: GuardSeverity = "critical"


class UrlOutputPolicyConfig(BaseModel):
    """L5 URL allow-list and markdown image policy."""

    allow: list[str] = Field(default_factory=list, max_length=200)
    images: Literal["deny", "allow"] = "deny"


class PiiOutputPolicyConfig(BaseModel):
    """L5 output unvaulted PII re-scan action."""

    action: Literal["redact", "block"] = "redact"


class OutputPolicyConfig(BaseModel):
    """L5 output inspection policy configuration."""

    enabled: bool = True
    canary: CanaryOutputPolicyConfig = Field(default_factory=CanaryOutputPolicyConfig)
    urls: UrlOutputPolicyConfig = Field(default_factory=UrlOutputPolicyConfig)
    pii: PiiOutputPolicyConfig = Field(default_factory=PiiOutputPolicyConfig)
    system_prompt_ngram_threshold: float = Field(default=0.35, gt=0.05, le=1.0)


class StreamingPolicyConfig(BaseModel):
    """Streaming SSE holdback buffer configuration."""

    holdback_tokens: int = Field(default=64, ge=0, le=512)


class TenantGuardrailPolicy(BaseModel):
    """Canonical schema for per-tenant HMAC-signed YAML guardrail policies."""

    version: int = Field(default=1, ge=1)
    input: InputPolicyConfig = Field(default_factory=InputPolicyConfig)
    retrieval: RetrievalPolicyConfig = Field(default_factory=RetrievalPolicyConfig)
    output: OutputPolicyConfig = Field(default_factory=OutputPolicyConfig)
    streaming: StreamingPolicyConfig = Field(default_factory=StreamingPolicyConfig)

    def to_layer_switches(
        self,
        override: GuardrailLayerSwitch | None = None,
    ) -> GuardrailLayerSwitch:
        """Resolve effective L0-L5 switches combining tenant policy with optional override."""
        base = GuardrailLayerSwitch(
            l0_normalizer=self.input.normalizer_enabled,
            l1_rules=self.input.rules.enabled,
            l2_classifier=self.input.classifier.enabled,
            l3_spotlighting=self.retrieval.spotlight,
            l4_ingest_scan=self.retrieval.ingest_scan_enabled,
            l5_output_guard=self.output.enabled,
        )
        if override is None:
            return base
        return GuardrailLayerSwitch(
            l0_normalizer=base.l0_normalizer and override.l0_normalizer,
            l1_rules=base.l1_rules and override.l1_rules,
            l2_classifier=base.l2_classifier and override.l2_classifier,
            l3_spotlighting=base.l3_spotlighting and override.l3_spotlighting,
            l4_ingest_scan=base.l4_ingest_scan and override.l4_ingest_scan,
            l5_output_guard=base.l5_output_guard and override.l5_output_guard,
        )


@dataclass(frozen=True, slots=True)
class LayerTiming:
    """Execution timing and decision telemetry recorded per guardrail layer."""

    layer: str
    duration_ms: float
    triggered: bool
    action: GuardAction
    reason_codes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class GuardrailVerdict:
    """Aggregate decision produced by L0-L5 guard checks with zero unmasked secrets."""

    action: GuardAction
    severity: GuardSeverity
    reason_codes: tuple[str, ...] = ()
    classifier_score: float | None = None
    sanitized_text: str = ""
    masked_excerpt: str | None = None
    layers: tuple[LayerTiming, ...] = ()
    policy_version: int = 1
    alert_critical: bool = False
    foreign_canary_detected: bool = False
    quarantine_layer: str | None = None
    triggering_layer: str = "L0"
    metrics_counts: dict[str, int] = field(default_factory=dict)
