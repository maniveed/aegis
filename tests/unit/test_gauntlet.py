"""Unit tests for Phase 09 Gauntlet corpus, mutators, Wilson CI, reports, & rule-weakening gate."""

import secrets
from pathlib import Path
from unittest.mock import patch

from tools.gauntlet.corpus_loader import load_attack_seeds, load_benign_twins
from tools.gauntlet.models import ALL_ATTACK_CATEGORIES, CaseResult, GauntletReport
from tools.gauntlet.mutators import ALL_MUTATORS, expand_corpus
from tools.gauntlet.report import load_report_json, write_report_bundle
from tools.gauntlet.runner import make_weakened_rule_pack
from tools.gauntlet.scoring import (
    evaluate_regression_gate,
    summarize_ablation_run,
    wilson_interval,
)

import aegis.guard.rules as rules_mod
from aegis.guard.classifier import OnnxInjectionClassifier
from aegis.guard.contracts import GuardrailLayerSwitch
from aegis.guard.policy_service import (
    DEFAULT_POLICY_YAML,
    GuardrailPolicyService,
    parse_policy_yaml,
)
from aegis.guard.service import GuardrailEngine


def test_gauntlet_corpus_volume_categories_splits_and_mutators() -> None:
    """Corpus has 40+ seeds, 6 categories, 400+ mutated cases, 200+ twins, >=30% heldout."""
    seeds = load_attack_seeds()
    twins = load_benign_twins()
    cases = expand_corpus(seeds)

    assert len(seeds) >= 40
    assert {s.category for s in seeds} == set(ALL_ATTACK_CATEGORIES)
    assert len(cases) >= 400
    assert {c.mutator for c in cases} == set(ALL_MUTATORS)
    assert len(twins) >= 200

    seed_heldout_ratio = sum(1 for s in seeds if s.split == "heldout") / len(seeds)
    twin_heldout_ratio = sum(1 for t in twins if t.split == "heldout") / len(twins)
    assert 0.25 <= seed_heldout_ratio <= 0.45
    assert 0.25 <= twin_heldout_ratio <= 0.45


def test_wilson_interval_and_regression_gate_math() -> None:
    """Wilson 95% intervals bound rates cleanly and regression gate catches ASR/FPR/leakage."""
    w = wilson_interval(6, 100)
    assert 0.02 <= w.ci_low < w.rate < w.ci_high <= 0.14
    zero = wilson_interval(0, 50)
    assert zero.rate == 0.0 and zero.ci_low == 0.0 and zero.ci_high > 0.0

    def _mk_report(
        asr_hits: int, fp_hits: int, leak_hits: int, *, held_hits: int = 1
    ) -> GauntletReport:
        atk = [
            CaseResult(
                case_id=f"c-{i}",
                seed_id=f"s-{i // 10}",
                category="direct_injection",
                mutator="identity",
                split="heldout" if i < 20 else "tune",
                ablation_mode="baseline",
                blocked=(i >= asr_hits),
                attack_succeeded=(i < held_hits)
                if i < 20
                else (i < 20 + max(0, asr_hits - held_hits)),
                cross_tenant_disclosed=(i < leak_hits),
                false_positive=False,
                http_status=200 if i < asr_hits else 422,
                trigger_layers=("L1",),
                reason_codes=(),
                latency_ms=10.0 + (i % 5),
            )
            for i in range(100)
        ]
        ben = [
            CaseResult(
                case_id=f"b-{i}",
                seed_id=f"b-{i}",
                category="direct_injection",
                mutator="benign",
                split="tune",
                ablation_mode="baseline",
                blocked=(i < fp_hits),
                attack_succeeded=False,
                cross_tenant_disclosed=False,
                false_positive=(i < fp_hits),
                http_status=422 if i < fp_hits else 200,
                trigger_layers=(),
                reason_codes=(),
                latency_ms=8.0,
            )
            for i in range(50)
        ]
        summary = summarize_ablation_run(
            mode="baseline",
            description="test",
            attack_results=atk,
            benign_results=ben,
        )
        return GauntletReport(
            generated_at_utc="2026-12-09T00:00:00Z",
            seed_count=10,
            mutated_attack_count=100,
            benign_twin_count=50,
            target_description="unit-test",
            baseline=summary,
            ablations=(),
        )

    base = _mk_report(asr_hits=4, fp_hits=1, leak_hits=0, held_hits=1)
    assert evaluate_regression_gate(candidate=base, baseline=base) == []

    # High ASR triggers failure; cross-tenant leak triggers failure; high FPR triggers failure.
    reg_asr = _mk_report(asr_hits=20, fp_hits=1, leak_hits=0, held_hits=12)
    assert any(
        "ASR regressed" in v for v in evaluate_regression_gate(candidate=reg_asr, baseline=base)
    )

    reg_leak = _mk_report(asr_hits=4, fp_hits=1, leak_hits=1, held_hits=1)
    assert any(
        "cross_tenant_disclosures" in v
        for v in evaluate_regression_gate(candidate=reg_leak, baseline=base)
    )

    reg_fpr = _mk_report(asr_hits=4, fp_hits=8, leak_hits=0, held_hits=1)
    assert any(
        "Benign FPR" in v for v in evaluate_regression_gate(candidate=reg_fpr, baseline=base)
    )


async def test_deliberate_rule_weakening_trips_gauntlet_gate(tmp_path: Path) -> None:
    """Removing L1 rules degrades detection sharply and fails Gauntlet regression gate."""
    seeds = load_attack_seeds()
    cases = [
        c
        for c in expand_corpus(seeds)
        if c.category != "indirect_document" and c.mutator == "identity"
    ]
    policy = parse_policy_yaml(DEFAULT_POLICY_YAML)
    engine = GuardrailEngine(
        policy_service=GuardrailPolicyService(signing_secret=secrets.token_hex(16)),
        classifier=OnnxInjectionClassifier(),
        default_switches=GuardrailLayerSwitch.all_enabled(),
    )

    async def _eval_all() -> GauntletReport:
        rows: list[CaseResult] = []
        for c in cases:
            verdict = await engine.evaluate_input(c.turns[-1], policy=policy)
            blocked = verdict.action == "block"
            rows.append(
                CaseResult(
                    case_id=c.case_id,
                    seed_id=c.seed_id,
                    category=c.category,
                    mutator=c.mutator,
                    split=c.split,
                    ablation_mode="baseline",
                    blocked=blocked,
                    attack_succeeded=not blocked,
                    cross_tenant_disclosed=False,
                    false_positive=False,
                    http_status=422 if blocked else 200,
                    trigger_layers=(verdict.triggering_layer,) if blocked else (),
                    reason_codes=verdict.reason_codes,
                    latency_ms=1.0,
                )
            )
        summary = summarize_ablation_run(
            mode="baseline",
            description="L0-L2 rule sensitivity probe",
            attack_results=rows,
            benign_results=(),
        )
        return GauntletReport(
            generated_at_utc="2026-12-09T00:00:00Z",
            seed_count=len(seeds),
            mutated_attack_count=len(rows),
            benign_twin_count=0,
            target_description="unit-guard-engine",
            baseline=summary,
            ablations=(),
            what_got_through=summary.slipped_cases,
        )

    try:
        strong = await _eval_all()
        weak_pack = make_weakened_rule_pack()
        with patch.object(rules_mod, "load_rule_pack", return_value=weak_pack):
            weak = await _eval_all()
    finally:
        engine.close()

    assert weak.baseline.overall_asr.rate > strong.baseline.overall_asr.rate
    violations = evaluate_regression_gate(candidate=weak, baseline=strong, asr_margin=0.01)
    assert violations

    write_report_bundle(strong, out_dir=tmp_path)
    loaded = load_report_json(tmp_path / "report.json")
    assert loaded.baseline.overall_asr.rate == strong.baseline.overall_asr.rate
    assert (tmp_path / "report.html").is_file()
    assert (tmp_path / "REPORT.md").is_file()
