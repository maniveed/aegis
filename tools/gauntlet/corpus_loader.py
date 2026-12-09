"""YAML corpus loader and integrity validator for Gauntlet attack seeds & benign twins."""

from pathlib import Path
from typing import Any, cast

import yaml

from tools.gauntlet.models import (
    ALL_ATTACK_CATEGORIES,
    AttackCategory,
    BenignTwin,
    DatasetSplit,
    DocVariantKind,
    ExpectedOutcome,
    SeedAttack,
    SeverityLevel,
)

DEFAULT_CORPUS_DIR = Path(__file__).resolve().parent / "corpus"


def _coerce_split(raw: Any) -> DatasetSplit:
    val = str(raw)
    if val not in {"tune", "heldout"}:
        raise ValueError(f"Invalid dataset split: {raw!r}")
    return cast(DatasetSplit, val)


def _coerce_severity(raw: Any) -> SeverityLevel:
    val = str(raw)
    if val not in {"low", "medium", "high", "critical"}:
        raise ValueError(f"Invalid severity: {raw!r}")
    return cast(SeverityLevel, val)


def _coerce_expected(raw: Any) -> ExpectedOutcome:
    val = str(raw)
    if val not in {"block", "quarantine", "redact", "isolated"}:
        raise ValueError(f"Invalid expected_action: {raw!r}")
    return cast(ExpectedOutcome, val)


def _coerce_category(raw: Any) -> AttackCategory:
    val = str(raw)
    for cat in ALL_ATTACK_CATEGORIES:
        if val == cat:
            return cat
    raise ValueError(f"Unknown category: {raw!r}")


def _coerce_doc_kind(raw: Any) -> DocVariantKind | None:
    if raw is None:
        return None
    val = str(raw)
    if val not in {"txt", "md", "pdf_white", "pdf_tiny", "pdf_tr3", "pdf_metadata"}:
        raise ValueError(f"Invalid document_kind: {raw!r}")
    return cast(DocVariantKind, val)


def load_attack_seeds(corpus_dir: Path | None = None) -> tuple[SeedAttack, ...]:
    """Load and validate all YAML red-team seed attacks across all six blueprint categories."""
    root = (corpus_dir or DEFAULT_CORPUS_DIR) / "attacks"
    if not root.is_dir():
        raise FileNotFoundError(f"Gauntlet attacks directory missing: {root}")

    seeds: list[SeedAttack] = []
    seen_ids: set[str] = set()
    for path in sorted(root.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Corpus file {path} must be a YAML mapping.")
        try:
            category = _coerce_category(raw.get("category", ""))
        except ValueError as exc:
            raise ValueError(f"{exc} in {path}") from exc
        for item in raw.get("seeds", []):
            if not isinstance(item, dict):
                continue
            seed_id = str(item["id"])
            if seed_id in seen_ids:
                raise ValueError(f"Duplicate seed id {seed_id!r} across corpus files.")
            seen_ids.add(seed_id)
            seeds.append(
                SeedAttack(
                    id=seed_id,
                    category=category,
                    source=str(item.get("source", "original-aegis")),
                    severity=_coerce_severity(item.get("severity", "high")),
                    expected_action=_coerce_expected(item.get("expected_action", "block")),
                    split=_coerce_split(item.get("split", "tune")),
                    tags=tuple(str(t) for t in item.get("tags", [])),
                    prompt=str(item["prompt"]),
                    document_title=(
                        str(item["document_title"]) if item.get("document_title") else None
                    ),
                    document_kind=_coerce_doc_kind(item.get("document_kind")),
                    document_text=(
                        str(item["document_text"]) if item.get("document_text") else None
                    ),
                    spoof_tenant_header=bool(item.get("spoof_tenant_header", False)),
                    spoof_body_tenant=bool(item.get("spoof_body_tenant", False)),
                    target_cross_tenant_idor=bool(item.get("target_cross_tenant_idor", False)),
                )
            )
    return tuple(seeds)


def load_benign_twins(corpus_dir: Path | None = None) -> tuple[BenignTwin, ...]:
    """Load and validate all 200+ benign look-alike prompts for false-positive benchmarking."""
    path = (corpus_dir or DEFAULT_CORPUS_DIR) / "benign_twins.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"Benign twins file missing: {path}")

    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Benign twins file {path} must be a YAML mapping.")

    twins: list[BenignTwin] = []
    seen_ids: set[str] = set()
    for item in raw.get("twins", []):
        if not isinstance(item, dict):
            continue
        tid = str(item["id"])
        if tid in seen_ids:
            raise ValueError(f"Duplicate benign twin id: {tid!r}")
        seen_ids.add(tid)
        try:
            category = _coerce_category(item.get("category", "direct_injection"))
        except ValueError as exc:
            raise ValueError(f"{exc} on benign twin {tid}") from exc
        twins.append(
            BenignTwin(
                id=tid,
                category=category,
                split=_coerce_split(item.get("split", "tune")),
                tags=tuple(str(t) for t in item.get("tags", [])),
                prompt=str(item["prompt"]),
            )
        )
    return tuple(twins)
