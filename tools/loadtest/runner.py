"""Load test suite orchestrator running k6 scenarios, sampling RSS/PG, and summarizing."""

import asyncio
import contextlib
import json
import os
import platform
import re
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.core.config import Settings, get_settings
from aegis.db.engine import build_async_engine
from tools.loadtest.models import (
    LoadBenchmarkBundle,
    ScenarioMetrics,
    SoakSample,
    StressStepPoint,
)
from tools.loadtest.profiler import (
    LoadCredentials,
    capture_cprofile_hotspots,
    capture_explain_and_pg_stats,
    compute_ledger_cost_per_1k,
    sample_pg_connections,
    seed_load_environment,
)
from tools.loadtest.report import detect_knee_rps, write_load_report_bundle

_SCRIPTS_DIR = Path(__file__).resolve().parent
_K6_IMAGE = "grafana/k6:0.55.0"
_TREND_STATS = "avg,min,med,max,p(90),p(95),p(99)"
_MEM_MB_RE = re.compile(r"([0-9.]+)\s*(KiB|MiB|GiB|kB|MB|GB|B)", re.IGNORECASE)


def _hardware_summary() -> str:
    cpu_cnt = os.cpu_count() or 1
    return f"{platform.system()} {platform.machine()} ({cpu_cnt} vCPU)"


def _parse_mem_mb(raw_usage: str) -> float:
    head = raw_usage.split("/", maxsplit=1)[0].strip()
    m = _MEM_MB_RE.search(head)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit in {"b"}:
        return val / (1024.0 * 1024.0)
    if unit in {"kb", "kib"}:
        return val / 1024.0
    if unit in {"gb", "gib"}:
        return val * 1024.0
    return val


def _sample_rss_mb(
    *, api_pid: int | None = None, compose_project: str = "aegis"
) -> tuple[float, float]:
    """Read (api_rss_mb, total_stack_rss_mb) via /proc or docker stats cleanly."""
    if api_pid is not None:
        status_path = Path(f"/proc/{api_pid}/status")
        if status_path.is_file():
            for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("VmRSS:"):
                    kb = float(line.split()[1])
                    mb = round(kb / 1024.0, 2)
                    return mb, mb
    if shutil.which("docker"):
        try:
            proc = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"],  # noqa: S607
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                api_mb = 0.0
                tot_mb = 0.0
                for ln in proc.stdout.splitlines():
                    parts = ln.split("\t", maxsplit=1)
                    if len(parts) != 2:
                        continue
                    cname, mem_str = parts
                    if compose_project in cname:
                        mb = _parse_mem_mb(mem_str)
                        tot_mb += mb
                        if "api" in cname:
                            api_mb += mb
                if tot_mb > 0:
                    return round(api_mb, 2), round(tot_mb, 2)
        except (OSError, subprocess.SubprocessError):
            return 0.0, 0.0
    return 0.0, 0.0


def _build_k6_cmd(
    *,
    script_name: str,
    summary_host_path: Path,
    env_vars: dict[str, str],
) -> tuple[list[str], Path]:
    """Build command invoking native k6 binary or containerized grafana/k6."""
    summary_host_path.parent.mkdir(parents=True, exist_ok=True)
    if shutil.which("k6"):
        cmd = [
            "k6",
            "run",
            f"--summary-trend-stats={_TREND_STATS}",
            "--summary-export",
            str(summary_host_path),
        ]
        for k, v in env_vars.items():
            cmd.extend(["--env", f"{k}={v}"])
        cmd.append(str(_SCRIPTS_DIR / script_name))
        return cmd, summary_host_path

    if not shutil.which("docker"):
        raise RuntimeError("Neither 'k6' nor 'docker' is installed to run Phase 10 k6 scripts.")
    out_dir = summary_host_path.parent.resolve()
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "host",
        "-v",
        f"{_SCRIPTS_DIR.resolve()}:/scripts:ro",
        "-v",
        f"{out_dir}:/out:rw",
    ]
    uid_fn = getattr(os, "getuid", None)
    gid_fn = getattr(os, "getgid", None)
    if callable(uid_fn) and callable(gid_fn):
        cmd.extend(["--user", f"{uid_fn()}:{gid_fn()}"])
    for k, v in env_vars.items():
        cmd.extend(["-e", f"{k}={v}"])
    cmd.extend(
        [
            _K6_IMAGE,
            "run",
            f"--summary-trend-stats={_TREND_STATS}",
            "--summary-export",
            f"/out/{summary_host_path.name}",
            f"/scripts/{script_name}",
        ]
    )
    return cmd, summary_host_path


def _metric_values(summary: dict[str, Any], name: str) -> dict[str, Any]:
    raw = summary.get("metrics", {}).get(name, {})
    if not isinstance(raw, dict):
        return {}
    nested = raw.get("values")
    if isinstance(nested, dict):
        return dict(nested)
    return dict(raw)


def _parse_standard_scenario(
    *,
    name: str,
    summary: dict[str, Any],
    duration_seconds: float,
    passed_thresholds: bool,
    latency_metric: str = "http_req_duration",
    err_metric: str = "http_req_failed",
    rl_metric: str | None = None,
) -> ScenarioMetrics:
    reqs = _metric_values(summary, "http_reqs")
    lat = _metric_values(summary, latency_metric)
    err = _metric_values(summary, err_metric)
    rl = _metric_values(summary, rl_metric) if rl_metric else {}
    return ScenarioMetrics(
        name=name,
        duration_seconds=round(duration_seconds, 2),
        total_requests=int(reqs.get("count", 0)),
        achieved_rps=round(float(reqs.get("rate", 0.0)), 2),
        p50_ms=round(float(lat.get("med", 0.0)), 2),
        p95_ms=round(float(lat.get("p(95)", 0.0)), 2),
        p99_ms=round(float(lat.get("p(99)", 0.0)), 2),
        error_rate=round(float(err.get("value", err.get("rate", 0.0))), 5),
        rate_limited_429_rate=round(float(rl.get("value", rl.get("rate", 0.0))), 5),
        passed_thresholds=passed_thresholds,
    )


async def _run_k6_scenario(
    *,
    name: str,
    script_name: str,
    work_dir: Path,
    env_vars: dict[str, str],
) -> tuple[dict[str, Any], float, bool]:
    summary_path = work_dir / f"{name}_summary.json"
    cmd, _ = _build_k6_cmd(
        script_name=script_name,
        summary_host_path=summary_path,
        env_vars=env_vars,
    )
    t0 = time.perf_counter()
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout_b, stderr_b = await proc.communicate()
    elapsed = time.perf_counter() - t0
    if proc.returncode not in {0, 99} or not summary_path.is_file():
        raise RuntimeError(
            f"k6 scenario {script_name} failed (rc={proc.returncode}): "
            f"{stderr_b.decode('utf-8', 'replace')[-600:]}\n"
            f"{stdout_b.decode('utf-8', 'replace')[-600:]}"
        )
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    return data, elapsed, proc.returncode == 0


async def _run_soak_with_sampling(
    *,
    work_dir: Path,
    env_vars: dict[str, str],
    admin_engine_settings: Settings,
    api_pid: int | None,
) -> tuple[dict[str, Any], float, bool, tuple[SoakSample, ...]]:
    summary_path = work_dir / "soak_summary.json"
    cmd, _ = _build_k6_cmd(
        script_name="soak.js",
        summary_host_path=summary_path,
        env_vars=env_vars,
    )
    admin_engine = build_async_engine(admin_engine_settings)
    samples: list[SoakSample] = []
    t0 = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        while proc.returncode is None:
            active, idle, total = await sample_pg_connections(admin_engine)
            api_mb, tot_mb = _sample_rss_mb(api_pid=api_pid)
            samples.append(
                SoakSample(
                    elapsed_seconds=round(time.perf_counter() - t0, 1),
                    api_rss_mb=api_mb,
                    total_rss_mb=tot_mb,
                    pg_active_conns=active,
                    pg_idle_conns=idle,
                    pg_total_conns=total,
                )
            )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), timeout=3.0)
        elapsed = time.perf_counter() - t0
        _stdout_b, stderr_b = await proc.communicate()
        if proc.returncode not in {0, 99} or not summary_path.is_file():
            raise RuntimeError(
                f"k6 soak failed (rc={proc.returncode}): "
                f"{stderr_b.decode('utf-8', 'replace')[-600:]}"
            )
        return (
            json.loads(summary_path.read_text(encoding="utf-8")),
            elapsed,
            proc.returncode == 0,
            tuple(samples),
        )
    finally:
        await admin_engine.dispose()


def _parse_stress_steps(
    *,
    summary: dict[str, Any],
    steps: list[float],
    step_seconds: float,
) -> tuple[StressStepPoint, ...]:
    out: list[StressStepPoint] = []
    for idx, rps in enumerate(steps[:8]):
        lat = _metric_values(summary, f"step_lat_{idx}")
        ok_cnt = int(_metric_values(summary, f"step_ok_{idx}").get("count", 0))
        rl_cnt = int(_metric_values(summary, f"step_rl_{idx}").get("count", 0))
        err_cnt = int(_metric_values(summary, f"step_err_{idx}").get("count", 0))
        total_cnt = ok_cnt + rl_cnt + err_cnt
        achieved = total_cnt / step_seconds if step_seconds > 0 else 0.0
        out.append(
            StressStepPoint(
                target_rps=rps,
                achieved_rps=round(achieved, 2),
                p50_ms=round(float(lat.get("med", 0.0)), 2),
                p95_ms=round(float(lat.get("p(95)", 0.0)), 2),
                p99_ms=round(float(lat.get("p(99)", 0.0)), 2),
                ok_count=ok_cnt,
                rate_limited_count=rl_cnt,
                error_count=err_cnt,
            )
        )
    return tuple(out)


async def run_full_load_suite(
    *,
    base_url: str,
    label: str,
    out_dir: Path,
    worker_config: str = "compose defaults",
    api_pid: int | None = None,
    stress_steps: tuple[int, ...] = (10, 20, 35, 50, 75, 100),
    stress_step_seconds: int = 12,
    baseline_rate: int = 20,
    baseline_duration: str = "20s",
    soak_duration: str = "45s",
    stream_vus: int = 200,
    settings: Settings | None = None,
) -> LoadBenchmarkBundle:
    """Execute full Section 5.5 k6 suite, profiling, EXPLAIN, and ledger cost audit."""
    cfg = settings or get_settings()
    creds: LoadCredentials = await seed_load_environment(cfg)
    run_started_utc = datetime.now(UTC)

    base_env = {
        "AEGIS_BASE_URL": base_url,
        "ORBIT_API_KEY": creds.orbit_api_key,
        "VERTEX_API_KEY": creds.vertex_api_key,
        "GUARDS_OFF_API_KEY": creds.guards_off_api_key,
        "NOISY_A_API_KEY": creds.noisy_a_api_key,
        "STEADY_B_API_KEY": creds.steady_b_api_key,
    }
    work_dir = out_dir / f"raw_{label}"
    work_dir.mkdir(parents=True, exist_ok=True)

    # 1. Smoke scenario
    smoke_raw, smoke_s, smoke_ok = await _run_k6_scenario(
        name="smoke",
        script_name="smoke.js",
        work_dir=work_dir,
        env_vars={**base_env, "K6_SMOKE_DURATION": "12s"},
    )
    smoke_metrics = _parse_standard_scenario(
        name="smoke",
        summary=smoke_raw,
        duration_seconds=smoke_s,
        passed_thresholds=smoke_ok,
        latency_metric="smoke_chat_duration_ms",
        err_metric="smoke_unexpected_errors",
    )

    # 2. Open-model Baseline scenario
    base_raw, base_s, base_ok = await _run_k6_scenario(
        name="baseline",
        script_name="baseline.js",
        work_dir=work_dir,
        env_vars={
            **base_env,
            "K6_BASELINE_RATE": str(baseline_rate),
            "K6_BASELINE_DURATION": baseline_duration,
        },
    )
    baseline_metrics = _parse_standard_scenario(
        name="baseline",
        summary=base_raw,
        duration_seconds=base_s,
        passed_thresholds=base_ok,
        latency_metric="baseline_chat_ms",
        err_metric="baseline_error_rate",
    )

    # 3. Stepped Stress Ramp (locate saturation knee cleanly)
    step_str = ",".join(str(x) for x in stress_steps)
    stress_raw, _stress_s, _stress_ok = await _run_k6_scenario(
        name="stress",
        script_name="stress.js",
        work_dir=work_dir,
        env_vars={
            **base_env,
            "K6_STRESS_STEPS": step_str,
            "K6_STRESS_STEP_SECONDS": str(stress_step_seconds),
        },
    )
    parsed_steps = _parse_stress_steps(
        summary=stress_raw,
        steps=[float(x) for x in stress_steps],
        step_seconds=float(stress_step_seconds),
    )
    knee_rps = detect_knee_rps(parsed_steps)

    # 4. Spike scenario (burst provoking 429 cleanly without 5xx cascade)
    spike_raw, spike_s, spike_ok = await _run_k6_scenario(
        name="spike",
        script_name="spike.js",
        work_dir=work_dir,
        env_vars={**base_env, "K6_SPIKE_BURST_RATE": "160"},
    )
    spike_metrics = _parse_standard_scenario(
        name="spike",
        summary=spike_raw,
        duration_seconds=spike_s,
        passed_thresholds=spike_ok,
        latency_metric="spike_chat_ms",
        err_metric="spike_5xx_rate",
        rl_metric="spike_429_rate",
    )

    # 5. Soak at ~40% of measured knee while sampling RSS + PG active connections
    soak_rate = max(6, round(knee_rps * 0.40))
    soak_raw, soak_s, soak_ok, soak_samples = await _run_soak_with_sampling(
        work_dir=work_dir,
        env_vars={
            **base_env,
            "K6_SOAK_RATE": str(soak_rate),
            "K6_SOAK_DURATION": soak_duration,
        },
        admin_engine_settings=cfg,
        api_pid=api_pid,
    )
    soak_metrics = _parse_standard_scenario(
        name="soak",
        summary=soak_raw,
        duration_seconds=soak_s,
        passed_thresholds=soak_ok,
        latency_metric="soak_chat_ms",
        err_metric="soak_error_rate",
    )

    # 6. Noisy Neighbor isolation (10x flood on A vs steady B)
    noisy_raw, _ns, _nok = await _run_k6_scenario(
        name="noisy_neighbor",
        script_name="noisy_neighbor.js",
        work_dir=work_dir,
        env_vars={**base_env, "K6_NOISY_PHASE_SECONDS": "12", "K6_NOISY_A_RATE": "50"},
    )
    solo_p99 = round(float(_metric_values(noisy_raw, "noisy_b_solo_ms").get("p(99)", 0.0)), 2)
    flood_p99 = round(float(_metric_values(noisy_raw, "noisy_b_flood_ms").get("p(99)", 0.0)), 2)
    delta_pct = round(((flood_p99 - solo_p99) / solo_p99) * 100.0, 2) if solo_p99 > 0 else 0.0
    a_429_count = int(_metric_values(noisy_raw, "noisy_a_429_count").get("count", 0))

    # 7. Guardrail tax (guards ON vs OFF under equal arrival rate)
    tax_raw, _ts, _tok = await _run_k6_scenario(
        name="guardrail_tax",
        script_name="guardrail_tax.js",
        work_dir=work_dir,
        env_vars={**base_env, "K6_GUARD_TAX_RATE": "12", "K6_GUARD_TAX_SECONDS": "12"},
    )
    on_p95 = round(float(_metric_values(tax_raw, "guards_on_ms").get("p(95)", 0.0)), 2)
    off_p95 = round(float(_metric_values(tax_raw, "guards_off_ms").get("p(95)", 0.0)), 2)
    tax_ms = round(on_p95 - off_p95, 2)

    # 8. Concurrent SSE Streaming (200 concurrent streams)
    stream_raw, _ss, _sok = await _run_k6_scenario(
        name="streaming",
        script_name="streaming.js",
        work_dir=work_dir,
        env_vars={**base_env, "K6_STREAM_VUS": str(stream_vus)},
    )
    ttft_vals = _metric_values(stream_raw, "stream_ttft_ms")
    ttft_p50 = round(float(ttft_vals.get("med", 0.0)), 2)
    ttft_p95 = round(float(ttft_vals.get("p(95)", 0.0)), 2)
    stream_completed = int(_metric_values(stream_raw, "stream_completed_count").get("count", 0))

    # 9. Database EXPLAIN + CPU cProfile + Ledger Cost per 1,000 requests
    explain_summary, pg_top = await capture_explain_and_pg_stats(
        settings=cfg,
        orbit_tenant_id=creds.orbit_tenant_id,
        label=label,
    )
    hotspots = await capture_cprofile_hotspots(
        settings=cfg,
        orbit_api_key=creds.orbit_api_key,
    )
    total_req, total_micros, per_1k_micros = await compute_ledger_cost_per_1k(
        settings=cfg,
        tenant_ids=(
            creds.orbit_tenant_id,
            creds.vertex_tenant_id,
            creds.guards_off_tenant_id,
            creds.steady_b_tenant_id,
        ),
        since_utc=run_started_utc,
    )

    bundle = LoadBenchmarkBundle(
        label=label,
        generated_at_utc=datetime.now(UTC).isoformat(),
        hardware_summary=_hardware_summary(),
        worker_config=worker_config,
        smoke=smoke_metrics,
        baseline=baseline_metrics,
        stress_steps=parsed_steps,
        knee_rps=knee_rps,
        spike=spike_metrics,
        soak=soak_metrics,
        soak_samples=soak_samples,
        noisy_neighbor_solo_p99_ms=solo_p99,
        noisy_neighbor_flood_p99_ms=flood_p99,
        noisy_neighbor_delta_pct=delta_pct,
        noisy_tenant_a_429_count=a_429_count,
        guardrail_on_p95_ms=on_p95,
        guardrail_off_p95_ms=off_p95,
        guardrail_tax_ms=tax_ms,
        streaming_concurrent_vus=stream_vus,
        streaming_ttft_p50_ms=ttft_p50,
        streaming_ttft_p95_ms=ttft_p95,
        streaming_completed_streams=stream_completed,
        cost_total_requests=total_req,
        cost_total_micros=total_micros,
        cost_per_1k_requests_micros=per_1k_micros,
        explain_summary=explain_summary,
        top_hotspots=hotspots,
        pg_stat_top_queries=pg_top,
    )
    write_load_report_bundle(bundle, out_dir=out_dir)
    return bundle
