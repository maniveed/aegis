# ADR-0008: End-to-End OpenTelemetry Tracing, Scrubbed Telemetry, OpenMetrics Exemplars, Alerts & Tenant Events Stream

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** 07 — Observability & SLOs

## Context

Phase 07 requires unified telemetry across the API and Celery worker (traces, structured logs, Prometheus metrics with trace exemplars, alert rules, and a tenant-scoped live SSE stage stream) while strictly preserving `AGENTS.md` Rule 7 (zero prompt text, PII, tokens, or secrets in telemetry) and bounded Prometheus label cardinality.

## Decisions

1. **OTLP Export, Redacting SpanProcessor & Outbox `traceparent` Propagation**
   - The FastAPI service and Celery worker configure an OpenTelemetry `TracerProvider` with HTTP OTLP export (enabled when `AEGIS_OTEL_EXPORTER_ENDPOINT` is set, non-blocking no-op/local processor otherwise).
   - A custom `RedactingSpanProcessor` inspects every completed span before batch export, removing any attribute matching forbidden content/secret keys (`prompt`, `query`, `content`, `raw`, `secret`, `password`, `authorization`, `token`, `cookie`, `messages`, `payload`) and scrubbing string values matching PII/secret patterns (Aadhaar, PAN, emails, Indian phone numbers, JWTs, `ae_live_*` API keys).
   - Migration `0008_telemetry_traceparent` adds a nullable `traceparent` column to `app.usage_events` and `app.ingest_jobs` so background rating, anomaly scans, and document ingestion continue the originating API trace even across asynchronous outbox/DB hops in addition to Celery header injection.

2. **OpenMetrics Exemplars & Bounded Tenant Metric Cardinality**
   - `/metrics` serves native OpenMetrics text (`application/openmetrics-text; version=1.0.0; charset=utf-8`) via `prometheus-client`, attaching live `TraceID` exemplars to `aegis_http_request_duration_seconds` and `aegis_chat_pipeline_duration_seconds` histograms when an active OTel span exists.
   - Because tenant cardinality is deliberately small (tens of tenants in v1), tenant-labelled business metrics cap distinct tracked `tenant_id` labels per process at `settings.telemetry_max_tenant_label_cardinality` (default `50`), collapsing overflow IDs to `"_other"` so unbounded synthetic tenants cannot explode TSDB cardinality.

3. **Structured JSON Log Redaction & Correlation**
   - `JsonLogFormatter` automatically injects active `trace_id`, `span_id`, `tenant_id` (UUID only), and `request_id` on every log record and recursively redacts PII/secret patterns before serialization.

4. **Tenant-Scoped Live Events SSE (`GET /v1/events`)**
   - Every pipeline stage entry/exit, guardrail verdict, token tally, and micro-USD cost tick publishes a strictly content-free event envelope (`TenantPipelineEvent`) via Redis channel `aegis:events:{tenant_id}` (with an in-process per-tenant subscriber fallback when Redis Pub/Sub is unavailable).
   - `GET /v1/events` requires `Permission.USAGE_READ`, subscribes strictly to the caller's verified `TenantContext.tenant_id`, and is validated by Prover to guarantee zero cross-tenant event leakage.

5. **Collector Pipeline, Multi-Window SLO Alerts & Alert Proof Harness**
   - `ops/otel/collector.yaml` scrubs sensitive attributes server-side, tail-samples (`100%` error, guardrail-blocked, or slow `> 500ms` traces; probabilistic sample on normal traces), and routes telemetry to Prometheus (with `exemplar-storage`), Tempo, Loki, and Alertmanager (`ops/alerts/aegis-alerts.yaml` covering all 8 Section 4.2 alerts including multi-window SLO fast burn).
   - `tools/prove_alerts.py` provokes all 8 Section 4.2 alert conditions against the metrics registry and Alertmanager/Prometheus evaluation pipeline, archiving captured firing notifications in `docs/evidence/phase-07/`.

## Consequences

- Every chat, ingest, or background billing job shares a single `trace_id` across API spans, structured logs, Prometheus exemplars, and live UI stage events without exposing prompts, documents, or PII.
- CI verifies zero secret/PII leakage across logs, spans, and metrics simultaneously via automated adversarial redaction tests and real Prometheus + Alertmanager container alert evaluation.
