"""CLI entrypoint for Phase 10 k6 load seeding, benchmarking, and before/after reporting."""

import argparse
import asyncio
import json
from collections.abc import Sequence
from pathlib import Path

from tools.loadtest.profiler import seed_load_environment
from tools.loadtest.report import load_bundle_json, write_load_report_bundle
from tools.loadtest.runner import run_full_load_suite


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI parser for seeding load tenants, running k6 benchmarks, & reporting."""
    parser = argparse.ArgumentParser(
        prog="aegis-loadtest",
        description="AEGIS Phase 10 k6 load test runner, profiler, and before/after report tool.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    sub.add_parser("seed", help="Seed load-test tenants and emit ephemeral API keys JSON.")

    run_cmd = sub.add_parser("run", help="Run full k6 benchmark, profiling, and cost audit.")
    run_cmd.add_argument("--base-url", default="http://localhost:8000", help="Target API base URL.")
    run_cmd.add_argument("--label", default="baseline", help="Snapshot label (e.g. before/after).")
    run_cmd.add_argument(
        "--out-dir",
        type=Path,
        default=Path("docs/evidence/load"),
        help="Directory for JSON snapshots, REPORT.md, and report.html.",
    )
    run_cmd.add_argument("--worker-config", default="uvicorn workers", help="Runtime descriptor.")
    run_cmd.add_argument("--api-pid", type=int, default=None, help="Optional API PID for RSS.")
    run_cmd.add_argument("--baseline-rate", type=int, default=20, help="Open-model baseline RPS.")
    run_cmd.add_argument("--baseline-duration", default="20s", help="Baseline k6 duration.")
    run_cmd.add_argument("--soak-duration", default="45s", help="Soak k6 duration.")
    run_cmd.add_argument("--stream-vus", type=int, default=200, help="Concurrent SSE VUs.")
    run_cmd.add_argument(
        "--stress-steps",
        default="10,20,35,50,75,100",
        help="Comma-separated RPS targets for stress knee curve.",
    )
    run_cmd.add_argument(
        "--stress-step-seconds",
        type=int,
        default=12,
        help="Duration in seconds per stress RPS step.",
    )

    cmp_cmd = sub.add_parser("compare", help="Generate before/after comparative report bundle.")
    cmp_cmd.add_argument("--before", type=Path, required=True, help="Path to before.json.")
    cmp_cmd.add_argument("--after", type=Path, required=True, help="Path to after.json.")
    cmp_cmd.add_argument(
        "--out-dir",
        type=Path,
        default=Path("docs/evidence/load"),
        help="Destination directory for comparative REPORT.md & report.html.",
    )
    return parser


async def _run_async(args: argparse.Namespace) -> int:
    if args.subcommand == "seed":
        creds = await seed_load_environment()
        print(
            json.dumps(
                {
                    "orbit_api_key": creds.orbit_api_key,
                    "vertex_api_key": creds.vertex_api_key,
                    "guards_off_api_key": creds.guards_off_api_key,
                    "noisy_a_api_key": creds.noisy_a_api_key,
                    "steady_b_api_key": creds.steady_b_api_key,
                }
            )
        )
        return 0

    if args.subcommand == "run":
        steps = tuple(int(x.strip()) for x in str(args.stress_steps).split(",") if x.strip())
        bundle = await run_full_load_suite(
            base_url=str(args.base_url),
            label=str(args.label),
            out_dir=Path(args.out_dir),
            worker_config=str(args.worker_config),
            api_pid=args.api_pid,
            stress_steps=steps,
            stress_step_seconds=int(args.stress_step_seconds),
            baseline_rate=int(args.baseline_rate),
            baseline_duration=str(args.baseline_duration),
            soak_duration=str(args.soak_duration),
            stream_vus=int(args.stream_vus),
        )
        print(
            f"Load suite [{bundle.label}] complete: "
            f"baseline_p95={bundle.baseline.p95_ms}ms "
            f"knee={bundle.knee_rps}rps "
            f"noisy_shift={bundle.noisy_neighbor_delta_pct:+.2f}% "
            f"cost_per_1k={bundle.cost_per_1k_requests_micros}micros"
        )
        return 0

    if args.subcommand == "compare":
        before = load_bundle_json(Path(args.before))
        after = load_bundle_json(Path(args.after))
        write_load_report_bundle(after, before=before, out_dir=Path(args.out_dir))
        print(
            f"Comparative report written to {args.out_dir}: "
            f"p95 {before.baseline.p95_ms}ms -> {after.baseline.p95_ms}ms"
        )
        return 0

    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `python -m tools.loadtest.cli`."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(asyncio.run(_run_async(args)))


if __name__ == "__main__":
    raise SystemExit(main())
