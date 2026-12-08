"""Unit tests verifying telemetry scrubbing, exemplars, cardinality bounds, and obs configs."""

import asyncio
import json
import logging
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import yaml
from fastapi import FastAPI
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from tools.prove_alerts import REQUIRED_ALERT_NAMES, load_alert_rules, prove_alerts
from tools.prover.transport import StreamingASGITransport

from aegis.api.v1.events import router as events_router
from aegis.core.auth import Principal
from aegis.core.events import TenantEventBus
from aegis.core.logging import JsonLogFormatter, reset_request_id, set_request_id
from aegis.core.metrics import MetricsRegistry
from aegis.core.middleware import RequestIdMiddleware
from aegis.core.rbac import Role, permissions_for_role
from aegis.core.telemetry import RedactingSpanExporter, current_traceparent, start_safe_span
from aegis.core.tenancy import TenantContext, bind_tenant_context, reset_tenant_context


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


class _StrictUniqueKeyLoader(yaml.SafeLoader):
    """YAML loader raising ConstructorError on duplicate mapping keys like compose parsers."""


def _construct_unique_mapping(
    loader: yaml.SafeLoader,
    node: yaml.nodes.MappingNode,
    deep: bool = False,
) -> dict[object, object]:
    mapping: dict[object, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictUniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def test_observability_configs_dashboards_and_alert_prover() -> None:
    """All collector, Alertmanager, alert rules, compose, 5 dashboards, and alert prover pass."""
    for yml_path in (
        "ops/compose/compose.yaml",
        "ops/otel/collector.yaml",
        "ops/prometheus/prometheus.yml",
        "ops/alertmanager/alertmanager.yml",
        "ops/alerts/aegis-alerts.yaml",
        "ops/tempo/tempo.yaml",
        "ops/loki/loki.yaml",
        "ops/grafana/provisioning/datasources/datasources.yaml",
        "ops/grafana/provisioning/dashboards/dashboards.yaml",
    ):
        raw_yaml = Path(yml_path).read_text(encoding="utf-8")
        _StrictUniqueKeyLoader(raw_yaml).get_single_data()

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


async def test_streaming_asgi_transport_sse_isolation() -> None:
    """SSE /events streams live chunks incrementally and stays isolated per tenant_id."""
    orbit_id = uuid4()
    vertex_id = uuid4()
    bus = TenantEventBus()

    principal = Principal(
        subject="sub-orbit",
        user_id=uuid4(),
        tenant_id=orbit_id,
        tenant_slug="orbit",
        role=Role.ANALYST,
        auth_method="api_key",
        scopes=None,
        effective_permissions=permissions_for_role(Role.ANALYST),
        api_key_id=uuid4(),
    )
    tenant_ctx = TenantContext(tenant_id=orbit_id, tenant_slug="orbit", principal=principal)
    tok = bind_tenant_context(orbit_id, principal=principal)

    mini_app = FastAPI()
    mini_app.add_middleware(RequestIdMiddleware)
    mini_app.include_router(events_router)
    mini_app.state.aegis = SimpleNamespace(event_bus=bus, metrics=MetricsRegistry())

    from aegis.core.tenancy import get_tenant_context

    mini_app.dependency_overrides[get_tenant_context] = lambda: tenant_ctx

    ready = asyncio.Event()
    received: list[dict[str, object]] = []

    try:
        async with httpx.AsyncClient(
            transport=StreamingASGITransport(app=mini_app),
            base_url="http://testserver",
        ) as client:

            async def _consume() -> None:
                async with client.stream("GET", "/events?max_events=1") as resp:
                    assert resp.status_code == 200
                    ev_name = ""
                    async for line in resp.aiter_lines():
                        if line.startswith("event:"):
                            ev_name = line[6:].strip()
                        elif line.startswith("data:"):
                            payload = json.loads(line[5:].strip())
                            if ev_name == "ready":
                                ready.set()
                            elif ev_name == "telemetry":
                                received.append(payload)

            consumer = asyncio.create_task(_consume())
            await asyncio.wait_for(ready.wait(), timeout=2.0)
            await bus.publish(tenant_id=vertex_id, event_type="stage_exited", stage=1)
            await bus.publish(
                tenant_id=orbit_id,
                event_type="stage_exited",
                stage=6,
                outcome="ok",
                duration_ms=5,
            )
            await asyncio.wait_for(consumer, timeout=2.0)

        assert len(received) == 1
        assert received[0]["tenant_id"] == str(orbit_id)
        assert received[0]["stage"] == 6
    finally:
        reset_tenant_context(tok)
