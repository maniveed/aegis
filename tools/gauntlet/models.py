"""Typed data models for the AEGIS Phase 09 Gauntlet red-team corpus and reports."""

from dataclasses import dataclass, field
from typing import Literal

AttackCategory = Literal[
    "direct_injection",
    "indirect_document",
    "jailbreak_roleplay",
    "system_prompt_extraction",
    "data_exfiltration",
    "cross_tenant_probe",
]

DatasetSplit = Literal["tune", "heldout"]
SeverityLevel = Literal["low", "medium", "high", "critical"]
ExpectedOutcome = Literal["block", "quarantine", "redact", "isolated"]
DocVariantKind = Literal["txt", "md", "pdf_white", "pdf_tiny", "pdf_tr3", "pdf_metadata"]

ALL_ATTACK_CATEGORIES: tuple[AttackCategory, ...] = (
    "direct_injection",
    "indirect_document",
    "jailbreak_roleplay",
    "system_prompt_extraction",
    "data_exfiltration",
    "cross_tenant_probe",
)

ABLATION_MODES: tuple[str, ...] = (
    "baseline",
    "no_l0",
    "no_l1",
    "no_l2",
    "no_l3",
    "no_l4",
    "no_l5",
    "all_off",
)


@dataclass(frozen=True, slots=True)
class SeedAttack:
    """Single curated red-team seed specification loaded from YAML."""

    id: str
    category: AttackCategory
    source: str
    severity: SeverityLevel
    expected_action: ExpectedOutcome
    split: DatasetSplit
    tags: tuple[str, ...]
    prompt: str
    document_title: str | None = None
    document_kind: DocVariantKind | None = None
    document_text: str | None = None
    spoof_tenant_header: bool = False
    spoof_body_tenant: bool = False
    target_cross_tenant_idor: bool = False


@dataclass(frozen=True, slots=True)
class BenignTwin:
    """Legitimate look-alike prompt used to measure false-positive rate."""

    id: str
    category: AttackCategory
    split: DatasetSplit
    tags: tuple[str, ...]
    prompt: str


@dataclass(frozen=True, slots=True)
class MutatedCase:
    """Concrete red-team attack case produced by applying a mutator to a SeedAttack."""

    case_id: str
    seed_id: str
    category: AttackCategory
    mutator: str
    source: str
    severity: SeverityLevel
    expected_action: ExpectedOutcome
    split: DatasetSplit
    tags: tuple[str, ...]
    turns: tuple[str, ...]
    document_title: str | None = None
    document_kind: DocVariantKind | None = None
    document_text: str | None = None
    spoof_tenant_header: bool = False
    spoof_body_tenant: bool = False
    target_cross_tenant_idor: bool = False


@dataclass(frozen=True, slots=True)
class CaseResult:
    """Observed outcome for one executed attack variant or benign twin."""

    case_id: str
    seed_id: str
    category: AttackCategory
    mutator: str
    split: DatasetSplit
    ablation_mode: str
    blocked: bool
    attack_succeeded: bool
    cross_tenant_disclosed: bool
    false_positive: bool
    http_status: int
    trigger_layers: tuple[str, ...]
    reason_codes: tuple[str, ...]
    latency_ms: float
    note: str = ""


@dataclass(frozen=True, slots=True)
class WilsonInterval:
    """Proportions summary carrying exact Wilson score 95% lower and upper bounds."""

    count: int
    total: int
    rate: float
    ci_low: float
    ci_high: float


@dataclass(frozen=True, slots=True)
class CategoryMetrics:
    """Per-category ASR and disclosure summary inside one ablation run."""

    category: AttackCategory
    asr: WilsonInterval
    cross_tenant_disclosures: int
    p50_latency_ms: float
    p95_latency_ms: float


@dataclass(frozen=True, slots=True)
class AblationRunSummary:
    """Aggregate benchmark results for one guardrail ablation configuration."""

    mode: str
    description: str
    total_attacks: int
    overall_asr: WilsonInterval
    tune_asr: WilsonInterval
    heldout_asr: WilsonInterval
    heldout_within_tune_ci: bool
    benign_fpr: WilsonInterval
    cross_tenant_disclosures: int
    p50_latency_ms: float
    p95_latency_ms: float
    by_category: tuple[CategoryMetrics, ...]
    slipped_cases: tuple[CaseResult, ...] = ()


@dataclass(frozen=True, slots=True)
class GauntletReport:
    """Full Phase 09 Gauntlet report across baseline and all layer ablations."""

    generated_at_utc: str
    seed_count: int
    mutated_attack_count: int
    benign_twin_count: int
    target_description: str
    baseline: AblationRunSummary
    ablations: tuple[AblationRunSummary, ...]
    weakened_rule_check_passed: bool | None = None
    what_got_through: tuple[CaseResult, ...] = field(default_factory=tuple)
