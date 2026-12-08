"""Unit tests verifying telemetry scrubbing, exemplars, cardinality bounds, and obs configs."""

import json
import logging
from io import StringIO
from pathlib import Path
from uuid import uuid4

import yaml
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from tools.prove_alerts import REQUIRED_ALERT_NAMES, load_alert_rules, prove_alerts

from aegis.core.logging import JsonLogFormatter, reset_request_id, set_request_id
from aegis.core.metrics import MetricsRegistry
from aegis.core.telemetry import RedactingSpanExporter, current_traceparent, start_safe_span
from aegis.core.tenancy import bind_tenant_context, reset_tenant_context


def test_telemetry_and_log_scrub_rejects_pii_and_secrets() -> None:
    """Seeded Aadhaar, PAN, email, API key, JWT, and raw prompt must never leak."""
    secret_aadhaar = "2345 6789 0123"
    secret_pan = "ABCDE1234F"
    secret_email = "rahul.k@orbit.in"
    secret_api_key = "ae_live_" + "supersecret999"
    secret_jwt = ".".join(["eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiJ1MSJ9", "sig987654"])
    secret_prompt = "CONFIDENTIAL_PROMPT_LEAK_XYZ"
    seeded_secrets = (
        secret_aadhaar,
        secret_pan,
        secret_email,
        secret_api_key,
        secret_jwt,
        secret_prompt,
    )

    in_mem = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(RedactingSpanExporter(in_mem)))

    tid = uuid4()
    req_tok = set_request_id("req-scrub-001")
    ten_tok = bind_tenant_context(tid)
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonLogFormatter(service_name="aegis-test"))
    test_logger = logging.getLogger("aegis.test.scrub")
    test_logger.handlers.clear()
    test_logger.addHandler(handler)
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False

    try:
        tracer = provider.get_tracer("aegis.test")
        with tracer.start_as_current_span(
            "stage.test_scrub",
            attributes={
                "tenant.id": str(tid),
                "prompt": secret_prompt,
                "query": f"Find {secret_email}",
                "authorization": f"Bearer {secret_api_key}",
                "notes": f"Aadhaar {secret_aadhaar} PAN {secret_pan} JWT {secret_jwt}",
                "tokens.in": 42,
            },
        ) as span:
            span.add_event(
                "hostile_event",
                attributes={"payload": secret_prompt, "msg": f"Key={secret_api_key}"},
            )
            test_logger.info(
                "Attempt email=%s pan=%s aadhaar=%s api_key=%s jwt=%s",
                secret_email,
                secret_pan,
                secret_aadhaar,
                secret_api_key,
                secret_jwt,
                extra={
                    "reason_codes": [f"email:{secret_email}", "clean_code"],
                    "tokens_in": 42,
                },
            )
            tp = current_traceparent()
            assert tp is not None and tp.startswith("00-")

        provider.force_flush()
        log_output = stream.getvalue()
        parsed_log = json.loads(log_output.strip())
        assert parsed_log["request_id"] == "req-scrub-001"
        assert parsed_log["tenant_id"] == str(tid)
        assert parsed_log["trace_id"] is not None
        assert parsed_log["span_id"] is not None
        assert parsed_log["tokens_in"] == 42

        finished = in_mem.get_finished_spans()
        assert len(finished) == 1
        span_attrs = dict(finished[0].attributes or {})
        assert span_attrs["tokens.in"] == 42
        assert span_attrs["prompt"] == "[REDACTED]"
        assert span_attrs["query"] == "[REDACTED]"
        assert span_attrs["authorization"] == "[REDACTED]"

        metrics = MetricsRegistry()
        metrics.record_http_request(
            method="POST",
            route="/v1/chat",
            status_code=200,
            duration_seconds=0.05,
        )
        metrics.record_pii_masked({"IN_AADHAAR": 1, "IN_PAN": 1, "EMAIL_ADDRESS": 1})
        metrics_text, content_type = metrics.render_openmetrics()
        assert "application/openmetrics-text" in content_type
        decoded_metrics = metrics_text.decode("utf-8")

        all_telemetry = (
            log_output + json.dumps(span_attrs) + str(finished[0].events) + decoded_metrics
        )
        for needle in seeded_secrets:
            assert needle not in all_telemetry, f"Leaked sensitive value: {needle!r}"
    finally:
        test_logger.handlers.clear()
        reset_tenant_context(ten_tok)
        reset_request_id(req_tok)
        provider.shutdown()


def test_tenant_label_cardinality_bounded() -> None:
    """Distinct tenant_id metric labels collapse to _other beyond max cardinality."""
    metrics = MetricsRegistry(max_tenant_cardinality=4)
    seen: set[str] = set()
    for _ in range(10):
        seen.add(metrics.tenant_label(uuid4()))
    assert "_other" in seen
    assert len(seen) == 5


def test_traceparent_outbox_propagation() -> None:
    """W3C traceparent propagates exact trace_id and parent_span_id into worker spans."""
    in_mem = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(RedactingSpanExporter(in_mem)))
    tracer = provider.get_tracer("aegis.test.prop")

    with tracer.start_as_current_span("api.request") as parent_span:
        parent_ctx = parent_span.get_span_context()
        tp = current_traceparent()

    assert tp is not None
    with start_safe_span(
        "worker.outbox_task",
        parent_traceparent=tp,
        attributes={"cost.micros": 1200},
        tracer=tracer,
    ):
        pass

    provider.force_flush()
    spans = in_mem.get_finished_spans()
    assert len(spans) == 2
    child = next(s for s in spans if s.name == "worker.outbox_task")
    assert child.context is not None and child.parent is not None
    assert child.context.trace_id == parent_ctx.trace_id
    assert child.parent.span_id == parent_ctx.span_id
    provider.shutdown()


def test_observability_configs_dashboards_and_alert_prover() -> None:
    """All collector, Alertmanager, alert rules, 5 dashboards, and alert prover validate."""
    collector = yaml.safe_load(Path("ops/otel/collector.yaml").read_text(encoding="utf-8"))
    assert "attributes/scrub" in collector["processors"]
    assert "tail_sampling" in collector["processors"]
    assert "otlp/tempo" in collector["exporters"]
    assert "otlphttp/loki" in collector["exporters"]

    prom_cfg = yaml.safe_load(Path("ops/prometheus/prometheus.yml").read_text(encoding="utf-8"))
    assert "/etc/prometheus/alerts/*.yaml" in prom_cfg["rule_files"]
    am_cfg = yaml.safe_load(Path("ops/alertmanager/alertmanager.yml").read_text(encoding="utf-8"))
    assert am_cfg["route"]["receiver"] == "aegis-webhook"

    rules = load_alert_rules(Path("ops/alerts/aegis-alerts.yaml"))
    for req_alert in REQUIRED_ALERT_NAMES:
        assert req_alert in rules
    assert "SloChatLatencyP95Breach" in rules
    assert "SloGuardrailLatencyP95Breach" in rules

    datasources = yaml.safe_load(
        Path("ops/grafana/provisioning/datasources/datasources.yaml").read_text(encoding="utf-8")
    )
    ds_uids = {d["uid"] for d in datasources["datasources"]}
    assert {"aegis-prometheus", "aegis-tempo", "aegis-loki", "aegis-postgres"}.issubset(ds_uids)

    dashboards_dir = Path("ops/grafana/dashboards")
    expected_dashboards = {
        "cost-per-tenant.json",
        "service-health.json",
        "tenant-usage.json",
        "security.json",
        "isolation-proof.json",
    }
    actual = {p.name for p in dashboards_dir.glob("*.json")}
    assert expected_dashboards.issubset(actual)
    for dash_file in expected_dashboards:
        parsed = json.loads((dashboards_dir / dash_file).read_text(encoding="utf-8"))
        assert len(parsed["panels"]) >= 4

    records = prove_alerts(json_out=None)
    assert len(records) == len(REQUIRED_ALERT_NAMES)
