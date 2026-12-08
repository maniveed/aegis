# Phase 07 Evidence — Observability & SLOs

- **Tag**: `phase-07-done`
- **Implementation Commits**: `c154b11`, `66ebe0f` (GitHub Actions CI run `48093795783`)
- **ADR**: [`docs/adr/0008-otel-redaction-exemplars-alerts-and-events-stream.md`](../../adr/0008-otel-redaction-exemplars-alerts-and-events-stream.md)

## Implemented Scope

- **OpenTelemetry Tracing, Auto-Instrumentation & Scrubbing (`apps/api/aegis/core/{redaction,telemetry,logging}.py`, `apps/worker/tasks.py`)**:
  - Singleton `_MuxSpanProcessor` on `TracerProvider` supporting repeated test/app lifecycles, auto-instrumenting `FastAPI` (excluding `healthz`, `readyz`, `metrics`), `SQLAlchemy`, `Redis`, `HTTPX`, and `Celery`.
  - Mandatory `RedactingSpanExporter` + `JsonLogFormatter` + `scrub_mapping` / `scrub_sensitive_text` stripping forbidden payload keys (`prompt`, `query`, `content`, `authorization`, `api_key`, etc. while allowing safe token counts) and masking Aadhaar, PAN, email, phone, JWT, and `ae_live_...` secrets before emission.
  - Added `stage.*` spans (`PipelineRunner`), `llm.complete` / `llm.stream` / `llm.embed` spans (`LLMRouter`), `worker.ingest_document` + child RAG spans (`rag/ingest.py`), and `cost.rate_usage_event` spans (`cost/rating.py`), persisting W3C `traceparent` cleanly across `app.usage_events` and `app.ingest_jobs` (Migration `0008_telemetry_traceparent.py`).
- **Prometheus RED & Business Metrics with OpenMetrics Trace Exemplars (`apps/api/aegis/core/metrics.py`, `apps/api/aegis/main.py`)**:
  - Exposed `/metrics` serving `application/openmetrics-text` with live `{"TraceID": ...}` exemplars on latency histograms (`aegis_http_request_duration_seconds`, `aegis_chat_pipeline_duration_seconds`, `aegis_guardrail_check_duration_seconds`, `aegis_rag_ingest_duration_seconds`) and bounded `tenant_id` label cardinality (`telemetry_max_tenant_label_cardinality`, overflow bucket `_other`).
- **Collector, Prometheus, Alertmanager, Grafana Provisioning & Dashboards (`ops/`)**:
  - Added OTel Collector config [`ops/otel/collector.yaml`](../../../ops/otel/collector.yaml) (`attributes/scrub`, `tail_sampling`, `otlp/tempo`, `otlphttp/loki`, `prometheus`), Tempo [`ops/tempo/tempo.yaml`](../../../ops/tempo/tempo.yaml), Loki [`ops/loki/loki.yaml`](../../../ops/loki/loki.yaml), Prometheus [`ops/prometheus/prometheus.yml`](../../../ops/prometheus/prometheus.yml), Alertmanager [`ops/alertmanager/alertmanager.yml`](../../../ops/alertmanager/alertmanager.yml), and all 8 Section 4.2 alerts + SLO burn-rate alerts in [`ops/alerts/aegis-alerts.yaml`](../../../ops/alerts/aegis-alerts.yaml).
  - Provisioned Grafana datasources & auto-loaded JSON dashboards (`cost-per-tenant.json`, `service-health.json`, `tenant-usage.json`, `security.json`, `isolation-proof.json`), wired into Compose `obs` and `full` profiles ([`ops/compose/compose.yaml`](../../../ops/compose/compose.yaml)).
- **Live Tenant-Scoped SSE Event Stream (`GET /v1/events`)**:
  - Added `TenantEventBus` ([`apps/api/aegis/core/events.py`](../../../apps/api/aegis/core/events.py)) backed by per-tenant Redis Pub/Sub channels (`aegis:events:{tenant_id}`) + bounded in-memory queues, exposed at `GET /v1/events` (`@requires(Permission.USAGE_READ)`) and covered by Isolation Prover vector `V9_EVENTS_SSE_ISOLATION`.

## Done-When Verification Evidence

All Phase 07 "Done when" criteria passed in CI run `48093795783` across unit property/scrub suites, live Testcontainers stacks (PostgreSQL 16 + Redis 7 + Prometheus `v2.55.1` + Alertmanager `v0.27.0`), `tools.prover.run`, and Docker Compose smoke:

1. **Exemplar Trace-to-Log Correlation & Outbox Propagation**:
   - `/metrics` returned `application/openmetrics-text` carrying `# {TraceID="..."}` exemplars (`tests/integration/test_observability.py::test_phase_07_otel_exemplars_scrub_worker_and_sse_events`).
   - `UsageEvent.traceparent` populated during `POST /v1/chat` and continued as parent `trace_id` into `cost.rate_usage_event`; worker outbox trace propagation verified in `test_traceparent_outbox_propagation`.
   - Docker Compose `/v1/readyz` verified JSON logs emitted by `api` containing matching `request_id`, `trace_id`, `span_id`, and `service="aegis-api"`.
2. **All 8 Section 4.2 Alerts Proven & Captured via Real Alertmanager Webhook**:
   - `python -m tools.prove_alerts` verified `8/8` Section 4.2 alerts (`CanaryTripped`, `CrossTenantRlsViolation`, `GuardrailLatencySloBreach`, `PiiDetectorFailure`, `TenantBudgetExceeded`, `AuditLogVerificationFailed`, `ProviderReconciliationVarianceHigh`, `LlmProviderOutage`) plus SLO burn-rate rules ([`alerts-proof.json`](./alerts-proof.json)).
   - Real `prom/prometheus:v2.55.1` (`--enable-feature=exemplar-storage`) + `prom/alertmanager:v0.27.0` + `tools/alert_webhook.py` delivered firing webhooks for all 8 required alerts inside `test_phase_07_real_prometheus_and_alertmanager_fire_webhook`.
3. **Zero PII/Secret Leakage Across Logs, Spans, Metrics & SSE**:
   - Hostile Aadhaar, PAN, email, API key, JWT, and prompt payloads scrubbed cleanly across unit (`test_telemetry_and_log_scrub_rejects_pii_and_secrets`) and full-stack container tests (`test_phase_07_otel_exemplars_scrub_worker_and_sse_events`).
4. **Live `/v1/events` SSE Tenant Isolation**:
   - Verified under both `test_phase_07_otel_exemplars_scrub_worker_and_sse_events` and Prover vector `V9_EVENTS_SSE_ISOLATION` (`398.27 ms` in `prover-report.json`): Vertex `/v1/events` received `1` Vertex event and `0` Orbit events while Orbit ran `/v1/chat`.
5. **CI Verification Summary (`48093795783`)**:
   - **Verify (`147574298168`, `2m2s`)**: `ruff check` (`All checks passed!`), `ruff format --check` (`156` files formatted), `mypy --strict` (`137` source files), `147 passed` unit tests (`50.47s`), `pii_eval` (`340/340`, `100.00%`), `guardrails_bench` (`+12.888 ms` added p95), and `gitleaks` (`34 commits scanned`, `no leaks found`).
   - **Containers & Compose (`147575755150`, `4m13s`)**: `9 passed` integration suites (`127.92s`), `tools.prover.run` `12/12` checks across `17` `app.*` tables on PostgreSQL `16.16`, and Compose `/v1/readyz` + `/v1/healthz` + RFC-7807 `404`/`401` smoke.
   - Artifacts: [`alerts-proof.json`](./alerts-proof.json), [`ci-obs-output.txt`](./ci-obs-output.txt), [`ci-verify-highlights.txt`](./ci-verify-highlights.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).

## Scope Notes & Test Boundaries

- Container integration (`Testcontainers`, including `prom/prometheus:v2.55.1` and `prom/alertmanager:v0.27.0`) and Compose smoke verification ran on GitHub Actions `ubuntu-latest` because local Windows Docker Desktop/WSL2 awaits a system reboot.
- Real Alertmanager webhook delivery was triggered via Prometheus rules loaded in `prom/prometheus:v2.55.1` and provoked metric notifications posted to `prom/alertmanager:v0.27.0`'s `/api/v2/alerts` endpoint routed through `ops/alertmanager/alertmanager.yml`; `StreamingASGITransport` drove live concurrent `/v1/events` SSE assertions cleanly inside single-loop integration/Prover runs without spawning an external uvicorn TCP listener.
