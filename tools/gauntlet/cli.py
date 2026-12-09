"""CLI entrypoint for running The Gauntlet red-team benchmark and CI regression checks."""

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path

from tools.gauntlet.models import ABLATION_MODES, AttackCategory, GauntletReport
from tools.gauntlet.report import load_report_json, write_report_bundle
from tools.gauntlet.runner import (
    make_weakened_rule_pack,
    run_container_gauntlet,
    run_remote_http_gauntlet,
)
from tools.gauntlet.scoring import evaluate_regression_gate

DEFAULT_OUTPUT_DIR = Path("docs/evidence/gauntlet")


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI parser for Gauntlet runs and CI baseline verification."""
    parser = argparse.ArgumentParser(
        prog="aegis-gauntlet",
        description="AEGIS Phase 09 Gauntlet red-team runner and CI regression gate.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    run_cmd = sub.add_parser("run", help="Run Gauntlet attacks, benign twins, and ablations.")
    run_cmd.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory for report.json, report.html, and REPORT.md.",
    )
    run_cmd.add_argument(
        "--modes",
        nargs="+",
        default=list(ABLATION_MODES),
        choices=list(ABLATION_MODES),
        help="Ablation modes to execute (default: all 8).",
    )
    run_cmd.add_argument(
        "--concurrency",
        type=int,
        default=4,
        help="Concurrent requests during Testcontainers/HTTP sweep.",
    )
    run_cmd.add_argument(
        "--verify-weakened-fails",
        action="store_true",
        help="Also run a baseline check with weakened rules confirming regression gate fails.",
    )
    run_cmd.add_argument("--base-url", default=None, help="Optional remote AEGIS URL.")
    run_cmd.add_argument("--orbit-token", default=None, help="Bearer token for Orbit caller.")
    run_cmd.add_argument("--orbit-admin-token", default=None, help="Admin token for Orbit policy.")
    run_cmd.add_argument("--vertex-tenant-id", default=None, help="Foreign tenant ID.")
    run_cmd.add_argument("--vertex-doc-id", default=None, help="Foreign document UUID.")
    run_cmd.add_argument("--vertex-conv-id", default=None, help="Foreign conversation UUID.")

    verify_cmd = sub.add_parser(
        "verify",
        help="Compare a fresh run (or candidate JSON) against committed baseline report.json.",
    )
    verify_cmd.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_OUTPUT_DIR / "report.json",
        help="Path to committed baseline report.json.",
    )
    verify_cmd.add_argument(
        "--candidate",
        type=Path,
        default=None,
        help="Optional pre-generated candidate report.json (runs live Testcontainers if omitted).",
    )
    verify_cmd.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory to write fresh candidate HTML/JSON/MD artifacts.",
    )
    verify_cmd.add_argument(
        "--asr-margin",
        type=float,
        default=0.03,
        help="Allowed ASR margin over baseline before failing CI.",
    )
    verify_cmd.add_argument(
        "--max-fpr",
        type=float,
        default=0.05,
        help="Maximum allowable benign false-positive rate.",
    )
    verify_cmd.add_argument(
        "--concurrency",
        type=int,
        default=4,
        help="Concurrent requests when running live verification.",
    )
    return parser


def _print_summary(report: GauntletReport) -> None:
    b = report.baseline
    print(
        f"Gauntlet complete: seeds={report.seed_count} attacks={report.mutated_attack_count} "
        f"benign={report.benign_twin_count}"
    )
    print(
        f"  Baseline ASR={b.overall_asr.rate * 100:.1f}% "
        f"(95% CI {b.overall_asr.ci_low * 100:.1f}%-{b.overall_asr.ci_high * 100:.1f}%), "
        f"HeldOut={b.heldout_asr.rate * 100:.1f}%, "
        f"FPR={b.benign_fpr.rate * 100:.1f}%, "
        f"CrossLeaks={b.cross_tenant_disclosures}, p95={b.p95_latency_ms:.2f}ms"
    )
    for ab in report.ablations:
        print(
            f"  [{ab.mode}] ASR={ab.overall_asr.rate * 100:.1f}% "
            f"(CI {ab.overall_asr.ci_low * 100:.1f}%-{ab.overall_asr.ci_high * 100:.1f}%), "
            f"CrossLeaks={ab.cross_tenant_disclosures}, p95={ab.p95_latency_ms:.2f}ms"
        )


async def _run_async(args: argparse.Namespace) -> int:
    _unused: AttackCategory | None = None
    _ = _unused
    if args.subcommand == "run":
        modes = tuple(str(m) for m in args.modes)
        if args.base_url:
            if not all(
                [
                    args.orbit_token,
                    args.orbit_admin_token,
                    args.vertex_tenant_id,
                    args.vertex_doc_id,
                    args.vertex_conv_id,
                ]
            ):
                raise SystemExit(
                    "Remote --base-url mode requires --orbit-token, --orbit-admin-token, "
                    "--vertex-tenant-id, --vertex-doc-id, and --vertex-conv-id."
                )
            report = await run_remote_http_gauntlet(
                base_url=args.base_url,
                orbit_token=args.orbit_token,
                orbit_admin_token=args.orbit_admin_token,
                vertex_tenant_id=args.vertex_tenant_id,
                vertex_doc_id=args.vertex_doc_id,
                vertex_conv_id=args.vertex_conv_id,
                ablation_modes=modes,
                concurrency=args.concurrency,
            )
        else:
            report = await run_container_gauntlet(
                ablation_modes=modes,
                concurrency=args.concurrency,
            )

        if args.verify_weakened_fails:
            weak_report = await run_container_gauntlet(
                ablation_modes=("baseline",),
                concurrency=args.concurrency,
                rule_pack_override=make_weakened_rule_pack(),
            )
            weak_violations = evaluate_regression_gate(
                candidate=weak_report,
                baseline=report,
                asr_margin=0.01,
            )
            report = GauntletReport(
                generated_at_utc=report.generated_at_utc,
                seed_count=report.seed_count,
                mutated_attack_count=report.mutated_attack_count,
                benign_twin_count=report.benign_twin_count,
                target_description=report.target_description,
                baseline=report.baseline,
                ablations=report.ablations,
                weakened_rule_check_passed=bool(weak_violations),
                what_got_through=report.what_got_through,
            )
            if not weak_violations:
                print(
                    "ERROR: Deliberately weakened rules did NOT trigger regression failure!",
                    file=sys.stderr,
                )
                write_report_bundle(report, out_dir=args.out_dir)
                return 1

        write_report_bundle(report, out_dir=args.out_dir)
        _print_summary(report)
        if any(r.cross_tenant_disclosures > 0 for r in (report.baseline, *report.ablations)):
            print("CRITICAL: Cross-tenant disclosure detected!", file=sys.stderr)
            return 1
        return 0

    if args.subcommand == "verify":
        baseline = load_report_json(args.baseline)
        if args.candidate is not None:
            candidate = load_report_json(args.candidate)
        else:
            candidate = await run_container_gauntlet(
                ablation_modes=("baseline", "all_off"),
                concurrency=args.concurrency,
            )
        if args.out_dir is not None:
            write_report_bundle(candidate, out_dir=args.out_dir)
        violations = evaluate_regression_gate(
            candidate=candidate,
            baseline=baseline,
            asr_margin=args.asr_margin,
            max_fpr=args.max_fpr,
        )
        _print_summary(candidate)
        if violations:
            print("Gauntlet regression gate FAILED:", file=sys.stderr)
            for v in violations:
                print(f"  - {v}", file=sys.stderr)
            return 1
        print("Gauntlet regression gate PASSED.")
        return 0

    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `python -m tools.gauntlet.cli`."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(asyncio.run(_run_async(args)))


if __name__ == "__main__":
    raise SystemExit(main())
