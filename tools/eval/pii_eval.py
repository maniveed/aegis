"""CLI evaluation script computing per-entity precision, recall, and F1 over labelled PII."""

import argparse
import json
from dataclasses import dataclass
from pathlib import Path

from aegis.privacy.recognizers import PiiDetection
from aegis.privacy.service import PiiEngine
from aegis.privacy.surrogates import canonical_entity_tag


@dataclass(slots=True)
class EntityMetrics:
    """True/false positive and negative counts for a single canonical PII category."""

    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        """Return precision in [0, 1] with 1.0 when zero positive predictions exist."""
        denom = self.tp + self.fp
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def recall(self) -> float:
        """Return recall in [0, 1] with 1.0 when zero ground-truth spans exist."""
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def f1(self) -> float:
        """Return harmonic mean of precision and recall."""
        p, r = self.precision, self.recall
        return ((2.0 * p * r) / (p + r)) if (p + r) > 0 else 0.0


@dataclass(frozen=True, slots=True)
class EvalSummary:
    """Complete per-entity and micro-averaged evaluation summary."""

    total_sentences: int
    per_entity: dict[str, EntityMetrics]
    micro: EntityMetrics


def _normalize_kind(entity_type: str) -> str:
    return canonical_entity_tag(entity_type)


def _spans_match(
    pred: PiiDetection,
    gold: tuple[str, int, int, str],
) -> bool:
    gold_tag, g_start, g_end, gold_val = gold
    if _normalize_kind(pred.entity_type) != gold_tag:
        return False
    overlap = min(pred.end, g_end) - max(pred.start, g_start)
    if overlap > 0:
        return True
    return pred.canonical_value == gold_val


def evaluate_dataset(
    dataset_path: Path,
    *,
    engine: PiiEngine | None = None,
) -> EvalSummary:
    """Run PiiEngine across every labelled record and score per-entity precision and recall."""
    resolved_engine = engine or PiiEngine()
    resolved_engine.warm_up()

    records = [
        json.loads(line)
        for line in dataset_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    per_entity: dict[str, EntityMetrics] = {}

    for rec in records:
        text = str(rec["text"])
        deny_list = [str(item) for item in rec.get("deny_list", ())]
        gold_entities: list[tuple[str, int, int, str]] = [
            (
                _normalize_kind(str(ent["entity_type"])),
                int(ent["start"]),
                int(ent["end"]),
                str(ent.get("value", text[int(ent["start"]) : int(ent["end"])])),
            )
            for ent in rec["entities"]
        ]
        _, preds = resolved_engine.detect_sync(text, tenant_deny_list=deny_list)

        matched_gold: set[int] = set()
        for pred in preds:
            pred_tag = _normalize_kind(pred.entity_type)
            bucket = per_entity.setdefault(pred_tag, EntityMetrics())
            matched_idx: int | None = None
            for idx, gold in enumerate(gold_entities):
                if idx in matched_gold:
                    continue
                if _spans_match(pred, gold):
                    matched_idx = idx
                    break
            if matched_idx is not None:
                matched_gold.add(matched_idx)
                bucket.tp += 1
            else:
                bucket.fp += 1

        for idx, (gold_tag, _, _, _) in enumerate(gold_entities):
            bucket = per_entity.setdefault(gold_tag, EntityMetrics())
            if idx not in matched_gold:
                bucket.fn += 1

    micro = EntityMetrics(
        tp=sum(m.tp for m in per_entity.values()),
        fp=sum(m.fp for m in per_entity.values()),
        fn=sum(m.fn for m in per_entity.values()),
    )
    return EvalSummary(
        total_sentences=len(records),
        per_entity=dict(sorted(per_entity.items())),
        micro=micro,
    )


def format_eval_table(summary: EvalSummary) -> str:
    """Format an ASCII precision/recall/F1 table suitable for CLI output and evidence."""
    header = (
        f"PII Evaluation ({summary.total_sentences} labelled sentences)\n"
        f"{'Entity':<14} {'TP':>5} {'FP':>5} {'FN':>5} {'Precision':>10} {'Recall':>10} {'F1':>8}\n"
        + ("-" * 64)
    )
    rows = [
        (
            f"{kind:<14} {m.tp:>5} {m.fp:>5} {m.fn:>5} "
            f"{m.precision:>9.2%} {m.recall:>9.2%} {m.f1:>7.2%}"
        )
        for kind, m in summary.per_entity.items()
    ]
    footer = (
        "-" * 64
        + f"\n{'MICRO_TOTAL':<14} {summary.micro.tp:>5} {summary.micro.fp:>5} "
        + f"{summary.micro.fn:>5} {summary.micro.precision:>9.2%} "
        + f"{summary.micro.recall:>9.2%} {summary.micro.f1:>7.2%}"
    )
    return "\n".join([header, *rows, footer])


def main() -> None:
    """CLI entrypoint running PII evaluation against tests/eval/pii_eval_set.jsonl."""
    parser = argparse.ArgumentParser(description="Evaluate AEGIS Presidio PII engine accuracy.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("tests/eval/pii_eval_set.jsonl"),
        help="Path to JSONL evaluation dataset.",
    )
    parser.add_argument(
        "--min-recall",
        type=float,
        default=0.90,
        help="Fail non-zero if micro recall drops below threshold.",
    )
    parser.add_argument(
        "--min-precision",
        type=float,
        default=0.90,
        help="Fail non-zero if micro precision drops below threshold.",
    )
    args = parser.parse_args()
    summary = evaluate_dataset(args.dataset)
    print(format_eval_table(summary))
    if summary.micro.recall < args.min_recall or summary.micro.precision < args.min_precision:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
