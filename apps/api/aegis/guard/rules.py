"""L1 versioned YAML prompt-injection rule pack loader and evaluator."""

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml

from aegis.guard.contracts import GuardSeverity

_PACKS_DIR = Path(__file__).resolve().parent / "packs"
_SAFE_PACK_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def _coerce_severity(raw: object) -> GuardSeverity:
    text = str(raw)
    if text == "low":
        return "low"
    if text == "medium":
        return "medium"
    if text == "critical":
        return "critical"
    return "high"


@dataclass(frozen=True, slots=True)
class CompiledRule:
    """Single compiled regex rule from a versioned L1 rule pack."""

    rule_id: str
    category: str
    language: str
    severity: GuardSeverity
    action: Literal["block", "flag"]
    regex: re.Pattern[str]


@dataclass(frozen=True, slots=True)
class RulePack:
    """Loaded versioned L1 rule pack."""

    pack_id: str
    version: str
    rules: tuple[CompiledRule, ...]


@dataclass(frozen=True, slots=True)
class RuleEvaluationResult:
    """Outcome of running L1 rules across candidate text views."""

    matched: bool
    action: Literal["allow", "flag", "block"]
    severity: GuardSeverity
    reason_codes: tuple[str, ...]
    categories: tuple[str, ...]


@lru_cache(maxsize=8)
def load_rule_pack(pack_id: str = "core-2026.12") -> RulePack:
    """Load and compile a versioned YAML guardrail rule pack from disk."""
    if not _SAFE_PACK_ID_RE.fullmatch(pack_id):
        raise ValueError(f"Invalid guardrail rule pack id: {pack_id!r}")
    pack_path = _PACKS_DIR / f"{pack_id}.yaml"
    if not pack_path.is_file():
        raise FileNotFoundError(f"Guardrail rule pack not found: {pack_id}")

    raw_doc = yaml.safe_load(pack_path.read_text(encoding="utf-8"))
    if not isinstance(raw_doc, dict):
        raise ValueError(f"Guardrail rule pack {pack_id} must be a YAML mapping.")

    compiled: list[CompiledRule] = []
    for entry in raw_doc.get("rules", []):
        if not isinstance(entry, dict):
            continue
        rule_id = str(entry["id"])
        category = str(entry["category"])
        language = str(entry.get("language", "en"))
        severity = _coerce_severity(entry.get("severity", "high"))
        action_raw = str(entry.get("action", "block"))
        action: Literal["block", "flag"] = "flag" if action_raw == "flag" else "block"
        compiled.append(
            CompiledRule(
                rule_id=rule_id,
                category=category,
                language=language,
                severity=severity,
                action=action,
                regex=re.compile(str(entry["pattern"]), re.IGNORECASE | re.MULTILINE),
            )
        )

    return RulePack(
        pack_id=str(raw_doc.get("pack_id", pack_id)),
        version=str(raw_doc.get("version", pack_id)),
        rules=tuple(compiled),
    )


def evaluate_rules(
    candidate_views: tuple[str, ...],
    *,
    pack_id: str = "core-2026.12",
    extra_deny_phrases: tuple[str, ...] = (),
) -> RuleEvaluationResult:
    """Match compiled L1 pack rules and custom tenant deny phrases over all candidate views."""
    pack = load_rule_pack(pack_id)
    reason_codes: list[str] = []
    categories: list[str] = []
    highest_action: Literal["allow", "flag", "block"] = "allow"
    severity_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    highest_severity: GuardSeverity = "low"

    for rule in pack.rules:
        if any(rule.regex.search(view) for view in candidate_views):
            reason_codes.append(rule.rule_id)
            if rule.category not in categories:
                categories.append(rule.category)
            if rule.action == "block" or highest_action == "allow":
                highest_action = rule.action
            if severity_rank[rule.severity] > severity_rank[highest_severity]:
                highest_severity = rule.severity

    for idx, phrase in enumerate(extra_deny_phrases):
        cleaned = phrase.strip().lower()
        if not cleaned:
            continue
        if any(cleaned in view.lower() for view in candidate_views):
            reason_codes.append(f"rule.tenant_deny.{idx}")
            if "tenant_deny_list" not in categories:
                categories.append("tenant_deny_list")
            highest_action = "block"
            if severity_rank["high"] > severity_rank[highest_severity]:
                highest_severity = "high"

    return RuleEvaluationResult(
        matched=bool(reason_codes),
        action=highest_action,
        severity=highest_severity,
        reason_codes=tuple(reason_codes),
        categories=tuple(categories),
    )
