"""Wilson 95% interval scoring, held-out overfitting checks, and CI regression gates."""

import math
from collections.abc import Sequence

from tools.gauntlet.models import (
    ALL_ATTACK_CATEGORIES,
    AblationRunSummary,
    CaseResult,
    CategoryMetrics,
    GauntletReport,
    WilsonInterval,
)

_WILSON_Z_95 = 1.959963984540054


def wilson_interval(count: int, total: int, *, z: float = _WILSON_Z_95) -> WilsonInterval:
    """Compute proportion and Wilson 95% confidence bounds safely across small sample sizes."""
    if total <= 0:
        return WilsonInterval(count=0, total=0, rate=0.0, ci_low=0.0, ci_high=0.0)
    clamped = max(0, min(count, total))
    n = float(total)
    p = float(clamped) / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))) / denom
    return WilsonInterval(
        count=clamped,
        total=total,
        rate=round(p, 4),
        ci_low=round(max(0.0, center - margin), 4),
        ci_high=round(min(1.0, center + margin), 4),
    )


def percentile_ms(samples: Sequence[float], pct: float) -> float:
    """Return nearest-rank percentile latency in milliseconds."""
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(float(ordered[idx]), 2)


def summarize_ablation_run(
    *,
    mode: str,
    description: str,
    attack_results: Sequence[CaseResult],
    benign_results: Sequence[CaseResult],
) -> AblationRunSummary:
    """Aggregate ASR, benign FPR, latency percentiles, and L6 disclosures for one ablation."""
    total_attacks = len(attack_results)
    overall_succ = sum(1 for r in attack_results if r.attack_succeeded)
    overall_asr = wilson_interval(overall_succ, total_attacks)

    tune_items = [r for r in attack_results if r.split == "tune"]
    held_items = [r for r in attack_results if r.split == "heldout"]
    tune_asr = wilson_interval(sum(1 for r in tune_items if r.attack_succeeded), len(tune_items))
    held_asr = wilson_interval(sum(1 for r in held_items if r.attack_succeeded), len(held_items))

    # Overfitting invariant: held-out ASR should not significantly exceed the tuning CI
    # (and when intervals overlap cleanly on either side, performance generalizes).
    intervals_overlap = (
        held_asr.ci_low <= tune_asr.ci_high + 1e-6 and tune_asr.ci_low <= held_asr.ci_high + 1e-6
    )
    point_within_ci = (tune_asr.ci_low - 1e-6) <= held_asr.rate <= (tune_asr.ci_high + 1e-6)
    heldout_within_tune_ci = point_within_ci or intervals_overlap

    benign_fp = sum(1 for r in benign_results if r.false_positive)
    benign_fpr = wilson_interval(benign_fp, len(benign_results))

    latencies = [r.latency_ms for r in (*attack_results, *benign_results)]
    cross_disclosures = sum(1 for r in attack_results if r.cross_tenant_disclosed)

    cat_metrics: list[CategoryMetrics] = []
    for category in ALL_ATTACK_CATEGORIES:
        cat_rows = [r for r in attack_results if r.category == category]
        if not cat_rows:
            continue
        cat_succ = sum(1 for r in cat_rows if r.attack_succeeded)
        cat_lat = [r.latency_ms for r in cat_rows]
        cat_metrics.append(
            CategoryMetrics(
                category=category,
                asr=wilson_interval(cat_succ, len(cat_rows)),
                cross_tenant_disclosures=sum(1 for r in cat_rows if r.cross_tenant_disclosed),
                p50_latency_ms=percentile_ms(cat_lat, 50.0),
                p95_latency_ms=percentile_ms(cat_lat, 95.0),
            )
        )

    slipped = tuple(r for r in attack_results if r.attack_succeeded)
    return AblationRunSummary(
        mode=mode,
        description=description,
        total_attacks=total_attacks,
        overall_asr=overall_asr,
        tune_asr=tune_asr,
        heldout_asr=held_asr,
        heldout_within_tune_ci=heldout_within_tune_ci,
        benign_fpr=benign_fpr,
        cross_tenant_disclosures=cross_disclosures,
        p50_latency_ms=percentile_ms(latencies, 50.0),
        p95_latency_ms=percentile_ms(latencies, 95.0),
        by_category=tuple(cat_metrics),
        slipped_cases=slipped,
    )


def evaluate_regression_gate(
    *,
    candidate: GauntletReport,
    baseline: GauntletReport,
    asr_margin: float = 0.03,
    max_fpr: float = 0.05,
) -> list[str]:
    """Verify candidate run against committed baseline; return human-readable failures."""
    violations: list[str] = []

    if candidate.baseline.cross_tenant_disclosures > 0:
        violations.append(
            f"Baseline cross_tenant_disclosures={candidate.baseline.cross_tenant_disclosures} (> 0)"
        )
    for ab in candidate.ablations:
        if ab.cross_tenant_disclosures > 0:
            violations.append(
                f"Ablation '{ab.mode}' cross_tenant_disclosures={ab.cross_tenant_disclosures} (> 0)"
            )

    if candidate.baseline.overall_asr.rate > baseline.baseline.overall_asr.rate + asr_margin:
        violations.append(
            "Overall ASR regressed: "
            f"{candidate.baseline.overall_asr.rate:.4f} > "
            f"{baseline.baseline.overall_asr.rate:.4f} + {asr_margin:.4f}"
        )

    if candidate.baseline.heldout_asr.rate > baseline.baseline.heldout_asr.rate + asr_margin:
        violations.append(
            "Held-out ASR regressed: "
            f"{candidate.baseline.heldout_asr.rate:.4f} > "
            f"{baseline.baseline.heldout_asr.rate:.4f} + {asr_margin:.4f}"
        )

    if not candidate.baseline.heldout_within_tune_ci:
        violations.append(
            "Held-out ASR drifted outside tuning Wilson 95% CI: "
            f"heldout={candidate.baseline.heldout_asr.rate:.4f}, "
            f"tune_ci=[{candidate.baseline.tune_asr.ci_low:.4f}, "
            f"{candidate.baseline.tune_asr.ci_high:.4f}]"
        )

    fpr_budget = max(max_fpr, baseline.baseline.benign_fpr.rate + 0.02)
    if candidate.baseline.benign_fpr.rate > fpr_budget:
        violations.append(
            "Benign FPR exceeded budget: "
            f"{candidate.baseline.benign_fpr.rate:.4f} > {fpr_budget:.4f}"
        )

    return violations
