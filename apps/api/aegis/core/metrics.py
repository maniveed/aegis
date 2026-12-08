"""Prometheus OpenMetrics RED & business metrics with bounded tenant label cardinality."""

from collections.abc import Callable
from threading import Lock
from typing import cast
from uuid import UUID

from opentelemetry import trace
from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram
from prometheus_client.openmetrics.exposition import (
    CONTENT_TYPE_LATEST as OPENMETRICS_CONTENT_TYPE,
)
from prometheus_client.openmetrics.exposition import generate_latest as generate_openmetrics

from aegis.core.redaction import scrub_sensitive_text

_BREAKER_STATE_MAP: dict[str, int] = {
    "closed": 0,
    "half_open": 1,
    "open": 2,
}


def current_exemplar_dict() -> dict[str, str] | None:
    """Return OpenMetrics {'TraceID': ...} exemplar when an active OTel trace exists."""
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return None
    return {"TraceID": f"{ctx.trace_id:032x}"}


class MetricsRegistry:
    """Isolated Prometheus metrics registry with OpenMetrics exemplar & cardinality guards."""

    def __init__(self, *, max_tenant_cardinality: int = 50) -> None:
        """Create isolated registry capping distinct tenant_id labels at max_tenant_cardinality."""
        self.registry = CollectorRegistry(auto_describe=True)
        self._max_tenants = max(1, max_tenant_cardinality)
        self._seen_tenants: set[str] = set()
        self._lock = Lock()

        self.http_requests_total = Counter(
            "aegis_http_requests",
            "Total HTTP requests handled by route and status code.",
            ["method", "route", "status_code"],
            registry=self.registry,
        )
        self.http_request_duration_seconds = Histogram(
            "aegis_http_request_duration_seconds",
            "HTTP request latency in seconds with trace exemplar.",
            ["method", "route"],
            buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
            registry=self.registry,
        )
        self.chat_pipeline_duration_seconds = Histogram(
            "aegis_chat_pipeline_duration_seconds",
            "Chat pipeline execution latency in seconds (excluding upstream provider).",
            ["outcome"],
            buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
            registry=self.registry,
        )
        self.guardrail_duration_seconds = Histogram(
            "aegis_guardrail_duration_seconds",
            "Guardrail stage evaluation duration in seconds.",
            ["stage", "layer"],
            buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5),
            registry=self.registry,
        )
        self.guardrail_blocks_total = Counter(
            "aegis_guardrail_blocks",
            "Guardrail blocks and quarantines by tenant, layer, and reason code.",
            ["tenant_id", "layer", "reason_code"],
            registry=self.registry,
        )
        self.pii_entities_masked_total = Counter(
            "aegis_pii_entities_masked",
            "PII entities masked by entity recognizer type.",
            ["entity_type"],
            registry=self.registry,
        )
        self.tokens_total = Counter(
            "aegis_tokens",
            "Token counts by tenant, provider, model, and direction.",
            ["tenant_id", "provider", "model", "direction"],
            registry=self.registry,
        )
        self.cost_micros_total = Counter(
            "aegis_cost_micros",
            "Billed/estimated integer micro-USD by tenant and feature.",
            ["tenant_id", "feature"],
            registry=self.registry,
        )
        self.budget_remaining_micros = Gauge(
            "aegis_budget_remaining_micros",
            "Remaining tenant monthly budget in integer micro-USD.",
            ["tenant_id"],
            registry=self.registry,
        )
        self.budget_utilization_pct = Gauge(
            "aegis_budget_utilization_pct",
            "Monthly budget utilization percentage (integer floor 0..100+).",
            ["tenant_id"],
            registry=self.registry,
        )
        self.limiter_rejections_total = Counter(
            "aegis_limiter_rejections",
            "Rate-limit or budget-gate rejections by tenant and limit kind.",
            ["tenant_id", "limit_kind"],
            registry=self.registry,
        )
        self.llm_provider_calls_total = Counter(
            "aegis_llm_provider_calls",
            "Upstream LLM calls by provider and outcome.",
            ["provider", "outcome"],
            registry=self.registry,
        )
        self.llm_breaker_state = Gauge(
            "aegis_llm_breaker_state",
            "Circuit breaker state (0=closed, 1=half_open, 2=open).",
            ["provider"],
            registry=self.registry,
        )
        self.canary_leak_total = Counter(
            "aegis_canary_leak",
            "Cross-tenant or own canary tripwire detections.",
            registry=self.registry,
        )
        self.rls_violation_total = Counter(
            "aegis_rls_violation",
            "Cross-tenant RLS or isolation violations detected.",
            registry=self.registry,
        )
        self.audit_verify_failures_total = Counter(
            "aegis_audit_verify_failures",
            "Audit hash-chain verification failures.",
            registry=self.registry,
        )
        self.spend_anomaly_alerts_total = Counter(
            "aegis_spend_anomaly_alerts",
            "Hourly EWMA z > 3 spend anomalies detected.",
            ["tenant_id"],
            registry=self.registry,
        )
        self.reconciliation_variance_bps = Gauge(
            "aegis_reconciliation_variance_bps",
            "Provider vs ledger variance in integer basis points.",
            ["provider"],
            registry=self.registry,
        )
        self.limiter_fallback_active = Gauge(
            "aegis_limiter_fallback_active",
            "1 when Redis outage caused rate limiter to engage local process fallback.",
            registry=self.registry,
        )
        self.wfq_queue_depth = Gauge(
            "aegis_wfq_queue_depth",
            "Active waiters queued inside WeightedFairScheduler.",
            registry=self.registry,
        )
        self.idempotency_replays_total = Counter(
            "aegis_idempotency_replays",
            "Cached responses replayed via Idempotency-Key without re-execution.",
            ["endpoint"],
            registry=self.registry,
        )
        self.audit_anchor_runs_total = Counter(
            "aegis_audit_anchor_runs",
            "Periodic Merkle root anchor writes by outcome.",
            ["outcome"],
            registry=self.registry,
        )

    def tenant_label(self, tenant_id: UUID | str | None) -> str:
        """Bound tenant_id metric label cardinality cleanly without leaking raw strings."""
        if tenant_id is None:
            return "_unknown"
        tid_str = scrub_sensitive_text(str(tenant_id))[:64]
        with self._lock:
            if tid_str in self._seen_tenants:
                return tid_str
            if len(self._seen_tenants) < self._max_tenants:
                self._seen_tenants.add(tid_str)
                return tid_str
            return "_other"

    def record_http_request(
        self,
        *,
        method: str,
        route: str,
        status_code: int,
        duration_seconds: float,
    ) -> None:
        """Record HTTP RED counters and observe duration histogram with TraceID exemplar."""
        safe_route = scrub_sensitive_text(route)[:128]
        self.http_requests_total.labels(
            method=method.upper(),
            route=safe_route,
            status_code=str(status_code),
        ).inc()
        self.http_request_duration_seconds.labels(
            method=method.upper(),
            route=safe_route,
        ).observe(max(0.0, duration_seconds), exemplar=current_exemplar_dict())

    def record_chat_pipeline(self, *, outcome: str, duration_seconds: float) -> None:
        """Record non-provider chat pipeline latency histogram with TraceID exemplar."""
        self.chat_pipeline_duration_seconds.labels(outcome=outcome).observe(
            max(0.0, duration_seconds),
            exemplar=current_exemplar_dict(),
        )

    def record_guardrail_block(
        self,
        *,
        tenant_id: UUID | str | None,
        layer: str,
        reason_code: str,
    ) -> None:
        """Increment guardrail block/quarantine counter cleanly."""
        self.guardrail_blocks_total.labels(
            tenant_id=self.tenant_label(tenant_id),
            layer=scrub_sensitive_text(layer)[:16],
            reason_code=scrub_sensitive_text(reason_code)[:64],
        ).inc()

    def record_pii_masked(self, entity_counts: dict[str, int]) -> None:
        """Increment PII entity counters strictly by entity recognizer label."""
        for entity_type, count in entity_counts.items():
            if count > 0:
                self.pii_entities_masked_total.labels(
                    entity_type=scrub_sensitive_text(entity_type)[:48],
                ).inc(count)

    def record_usage_metrics(
        self,
        *,
        tenant_id: UUID | str,
        feature: str,
        provider: str,
        model: str,
        tokens_in: int,
        tokens_out: int,
        tokens_cached: int,
        cost_micros: int,
    ) -> None:
        """Record token and integer micro-USD business metrics for a metered operation."""
        t_lbl = self.tenant_label(tenant_id)
        safe_prov = scrub_sensitive_text(provider)[:32]
        safe_model = scrub_sensitive_text(model)[:64]
        if tokens_in > 0:
            self.tokens_total.labels(
                tenant_id=t_lbl, provider=safe_prov, model=safe_model, direction="in"
            ).inc(tokens_in)
        if tokens_out > 0:
            self.tokens_total.labels(
                tenant_id=t_lbl, provider=safe_prov, model=safe_model, direction="out"
            ).inc(tokens_out)
        if tokens_cached > 0:
            self.tokens_total.labels(
                tenant_id=t_lbl, provider=safe_prov, model=safe_model, direction="cached"
            ).inc(tokens_cached)
        if cost_micros > 0:
            self.cost_micros_total.labels(
                tenant_id=t_lbl,
                feature=scrub_sensitive_text(feature)[:24],
            ).inc(cost_micros)

    def record_budget_state(
        self,
        *,
        tenant_id: UUID | str,
        spend_micros: int,
        limit_micros: int,
    ) -> None:
        """Update remaining micro-USD and utilization % gauges for a tenant."""
        if limit_micros <= 0:
            return
        t_lbl = self.tenant_label(tenant_id)
        remaining = max(0, limit_micros - spend_micros)
        utilization = (spend_micros * 100) // limit_micros
        self.budget_remaining_micros.labels(tenant_id=t_lbl).set(remaining)
        self.budget_utilization_pct.labels(tenant_id=t_lbl).set(utilization)

    def record_breaker_state(self, *, provider: str, state_name: str) -> None:
        """Export provider circuit breaker state as 0=closed, 1=half_open, 2=open."""
        self.llm_breaker_state.labels(provider=scrub_sensitive_text(provider)[:32]).set(
            _BREAKER_STATE_MAP.get(state_name, 0)
        )

    def record_limiter_rejection(self, *, tenant_id: UUID | str, limit_kind: str) -> None:
        """Increment bounded rate-limit or concurrency rejection counter cleanly."""
        self.limiter_rejections_total.labels(
            tenant_id=self.tenant_label(tenant_id),
            limit_kind=scrub_sensitive_text(limit_kind)[:40],
        ).inc()

    def record_audit_verify_failure(self) -> None:
        """Increment critical audit verification / Merkle mismatch counter."""
        self.audit_verify_failures_total.inc()

    def render_openmetrics(self) -> tuple[bytes, str]:
        """Serialize registry in OpenMetrics text format preserving TraceID exemplars."""
        renderer = cast(Callable[[CollectorRegistry], bytes], generate_openmetrics)
        return bytes(renderer(self.registry)), OPENMETRICS_CONTENT_TYPE


_DEFAULT_METRICS = MetricsRegistry()


def get_default_metrics() -> MetricsRegistry:
    """Return process default MetricsRegistry used by worker processes and fallback paths."""
    return _DEFAULT_METRICS


def set_default_metrics_max_cardinality(max_cardinality: int) -> None:
    """Adjust max tenant label cardinality on the shared fallback MetricsRegistry."""
    with _DEFAULT_METRICS._lock:
        _DEFAULT_METRICS._max_tenants = max(1, max_cardinality)
