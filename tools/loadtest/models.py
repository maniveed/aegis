"""Typed dataclasses representing k6 load metrics, soak samples, profiling, and costs."""

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class StressStepPoint:
    """Measured latency, achieved RPS, 429 rate, and error rate for one stress step."""

    target_rps: float
    achieved_rps: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    ok_count: int
    rate_limited_count: int
    error_count: int


@dataclass(frozen=True, slots=True)
class SoakSample:
    """Point-in-time memory RSS and PostgreSQL connection count during sustained load."""

    elapsed_seconds: float
    api_rss_mb: float
    total_rss_mb: float
    pg_active_conns: int
    pg_idle_conns: int
    pg_total_conns: int


@dataclass(frozen=True, slots=True)
class ScenarioMetrics:
    """Aggregated metrics emitted for one executed k6 scenario."""

    name: str
    duration_seconds: float
    total_requests: int
    achieved_rps: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    error_rate: float
    rate_limited_429_rate: float
    passed_thresholds: bool
    extra: dict[str, float | int | str | bool] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ExplainSummary:
    """PostgreSQL EXPLAIN (ANALYZE, BUFFERS) summary captured on retrieval SQL."""

    label: str
    execution_ms: float
    planning_ms: float
    shared_hit_blocks: int
    shared_read_blocks: int
    sql_round_trips: int
    plan_text: str


@dataclass(frozen=True, slots=True)
class HotspotFrame:
    """CPU profiler hotspot frame captured via cProfile/py-spy during load."""

    function: str
    ncalls: int
    tottime_ms: float
    cumtime_ms: float
    pct_of_total: float


@dataclass(frozen=True, slots=True)
class LoadBenchmarkBundle:
    """Complete Phase 10 benchmark capture covering scenarios, profiling, soak, and cost."""

    label: str
    generated_at_utc: str
    hardware_summary: str
    worker_config: str
    smoke: ScenarioMetrics
    baseline: ScenarioMetrics
    stress_steps: tuple[StressStepPoint, ...]
    knee_rps: float
    spike: ScenarioMetrics
    soak: ScenarioMetrics
    soak_samples: tuple[SoakSample, ...]
    noisy_neighbor_solo_p99_ms: float
    noisy_neighbor_flood_p99_ms: float
    noisy_neighbor_delta_pct: float
    noisy_tenant_a_429_count: int
    guardrail_on_p95_ms: float
    guardrail_off_p95_ms: float
    guardrail_tax_ms: float
    streaming_concurrent_vus: int
    streaming_ttft_p50_ms: float
    streaming_ttft_p95_ms: float
    streaming_completed_streams: int
    cost_total_requests: int
    cost_total_micros: int
    cost_per_1k_requests_micros: int
    explain_summary: ExplainSummary
    top_hotspots: tuple[HotspotFrame, ...]
    pg_stat_top_queries: tuple[dict[str, float | int | str], ...] = ()
