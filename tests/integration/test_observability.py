"""Container integration tests verifying OTel exemplars, scrub, worker trace, SSE & alerts."""

import asyncio
import json
import logging
import time
from io import StringIO
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import select
from testcontainers.core.container import DockerContainer
from testcontainers.core.network import Network
from testcontainers.core.wait_strategies import HttpWaitStrategy
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer
from tools.prove_alerts import REQUIRED_ALERT_NAMES, prove_alerts
from tools.prover.transport import StreamingASGITransport
from tools.seed.seed_tenants import seed_colliding_tenants

from aegis.core.config import Settings
from aegis.core.logging import JsonLogFormatter
from aegis.core.tenancy import tenant_session_scope
from aegis.cost.rating import rate_pending_usage_events
from aegis.db.engine import build_async_engine, build_runtime_engine, build_session_factory
from aegis.db.models import UsageEvent
from aegis.main import create_app


@pytest.mark.integration
async def test_phase_07_otel_exemplars_scrub_worker_and_sse_events() -> None:
    """Verify scrubbed logs/spans, TraceID exemplars, outbox traceparent, and SSE /v1/events."""
    with (
        PostgresContainer("pgvector/pgvector:pg16", driver="asyncpg") as pg,
        RedisContainer("redis:7-alpine") as redis_box,
    ):
        database_url = pg.get_connection_url()
        redis_host = redis_box.get_container_host_ip()
        redis_port = redis_box.get_exposed_port(redis_box.port)
        redis_url = f"redis://{redis_host}:{redis_port}/0"

        alembic_cfg = Config("alembic.ini")
        alembic_cfg.set_main_option("sqlalchemy.url", database_url)
        await asyncio.to_thread(command.upgrade, alembic_cfg, "head")

        settings = Settings(
            env="ci",
            database_url=database_url,
            redis_url=redis_url,
            celery_task_always_eager=True,
        )
        admin_engine = build_async_engine(settings)
        app_engine = build_runtime_engine(settings)
        app_sessions = build_session_factory(app_engine)

        try:
            seeded = await seed_colliding_tenants(
                admin_engine=admin_engine,
                app_engine=app_engine,
                settings=settings,
            )
            orbit = seeded.orbit
            vertex = seeded.vertex
            orbit_hdr = {"Authorization": f"Bearer {orbit.analyst_api_key}"}
            vertex_hdr = {"Authorization": f"Bearer {vertex.analyst_api_key}"}

            app = create_app(settings, capture_telemetry_in_memory=True)
            log_stream = StringIO()
            mem_handler = logging.StreamHandler(log_stream)
            mem_handler.setFormatter(JsonLogFormatter(service_name="aegis-api"))
            root_logger = logging.getLogger()

            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=StreamingASGITransport(app=app),
                    base_url="http://testserver",
                ) as api,
            ):
                root_logger.addHandler(mem_handler)
                try:
                    orbit_ready = asyncio.Event()
                    orbit_events: list[dict[str, object]] = []
                    vertex_events: list[dict[str, object]] = []
                    vertex_ready = asyncio.Event()

                    async def _sub_orbit() -> None:
                        async with api.stream(
                            "GET",
                            "/v1/events?max_events=4",
                            headers=orbit_hdr,
                        ) as resp:
                            assert resp.status_code == 200
                            ev_name = ""
                            async for line in resp.aiter_lines():
                                if line.startswith("event:"):
                                    ev_name = line[6:].strip()
                                elif line.startswith("data:"):
                                    data = json.loads(line[5:].strip())
                                    if ev_name == "ready":
                                        orbit_ready.set()
                                    elif ev_name == "telemetry":
                                        orbit_events.append(data)

                    async def _sub_vertex() -> None:
                        async with api.stream(
                            "GET",
                            "/v1/events?max_events=1",
                            headers=vertex_hdr,
                        ) as resp:
                            assert resp.status_code == 200
                            ev_name = ""
                            async for line in resp.aiter_lines():
                                if line.startswith("event:"):
                                    ev_name = line[6:].strip()
                                elif line.startswith("data:"):
                                    data = json.loads(line[5:].strip())
                                    if ev_name == "ready":
                                        vertex_ready.set()
                                    elif ev_name == "telemetry":
                                        vertex_events.append(data)

                    t_orb = asyncio.create_task(_sub_orbit())
                    t_vtx = asyncio.create_task(_sub_vertex())
                    await asyncio.wait_for(orbit_ready.wait(), timeout=5.0)
                    await asyncio.wait_for(vertex_ready.wait(), timeout=5.0)

                    hostile_email = "rahul.secret@orbit.in"
                    hostile_pan = "ABCDE9876Z"
                    hostile_key = "ae_live_hostile_secret_99"
                    hostile_prompt = (
                        f"Mail {hostile_email} about PAN {hostile_pan} and key {hostile_key}"
                    )

                    chat_resp = await api.post(
                        "/v1/chat",
                        headers={**orbit_hdr, "X-Request-ID": "p07-chat-trace-1"},
                        json={"query": hostile_prompt, "model_alias": "fast"},
                    )
                    assert chat_resp.status_code == 200, chat_resp.text

                    vertex_chat = await api.post(
                        "/v1/chat",
                        headers={**vertex_hdr, "X-Request-ID": "p07-vtx-trace-1"},
                        json={"query": "List clinic check-in hours.", "model_alias": "fast"},
                    )
                    assert vertex_chat.status_code == 200, vertex_chat.text

                    await asyncio.wait_for(t_orb, timeout=5.0)
                    await asyncio.wait_for(t_vtx, timeout=5.0)

                    metrics_resp = await api.get("/metrics")
                    assert metrics_resp.status_code == 200
                    assert "application/openmetrics-text" in metrics_resp.headers["content-type"]
                    metrics_body = metrics_resp.text
                    assert '# {TraceID="' in metrics_body
                    assert "aegis_http_request_duration_seconds_bucket" in metrics_body
                    assert "aegis_chat_pipeline_duration_seconds_bucket" in metrics_body
                    assert "aegis_pii_entities_masked_total" in metrics_body
                    assert "aegis_tokens_total" in metrics_body
                    assert "aegis_cost_micros_total" in metrics_body

                    state = app.state.aegis
                    state.telemetry.force_flush()
                    assert state.telemetry.in_memory_exporter is not None
                    spans = list(state.telemetry.in_memory_exporter.get_finished_spans())
                    span_names = {s.name for s in spans}
                    assert "stage.request_identity" in span_names
                    assert "stage.input_guard" in span_names
                    assert "stage.pii_tokenize" in span_names
                    assert "stage.llm_route_and_call" in span_names
                    assert "stage.meter_audit_emit" in span_names

                    # Rate usage_events inside Orbit and verify child span continues same trace_id.
                    async with tenant_session_scope(
                        app_sessions,
                        tenant_id=orbit.tenant_id,
                    ) as session:
                        ev_rows = list((await session.execute(select(UsageEvent))).scalars().all())
                        chat_ev = next(e for e in ev_rows if e.request_id == "p07-chat-trace-1")
                        assert chat_ev.traceparent is not None
                        expected_trace_hex = chat_ev.traceparent.split("-")[1]
                        rated = await rate_pending_usage_events(session)
                        assert rated >= 1

                    state.telemetry.force_flush()
                    all_spans = list(state.telemetry.in_memory_exporter.get_finished_spans())
                    rater_spans = [s for s in all_spans if s.name == "cost.rate_usage_event"]
                    assert rater_spans
                    assert any(
                        f"{s.context.trace_id:032x}" == expected_trace_hex
                        for s in rater_spans
                        if s.context is not None
                    )

                    # Verify live /v1/events tenant isolation and content-free payloads.
                    assert orbit_events
                    assert all(e["tenant_id"] == str(orbit.tenant_id) for e in orbit_events)
                    assert vertex_events
                    assert all(e["tenant_id"] == str(vertex.tenant_id) for e in vertex_events)

                    # Scrubbing check across logs, spans, metrics, and SSE payloads.
                    all_text = (
                        log_stream.getvalue()
                        + metrics_body
                        + json.dumps([dict(s.attributes or {}) for s in all_spans])
                        + json.dumps(orbit_events)
                    )
                    for needle in (hostile_email, hostile_pan, hostile_key, "CONFIDENTIAL"):
                        assert needle not in all_text, f"Telemetry leaked secret {needle!r}"
                finally:
                    root_logger.removeHandler(mem_handler)
        finally:
            await app_engine.dispose()
            await admin_engine.dispose()


@pytest.mark.integration
def test_phase_07_real_prometheus_and_alertmanager_fire_webhook() -> None:
    """Validate alert rules in Prometheus 2.55.1 and capture real Alertmanager webhook posts."""
    repo_root = Path.cwd()
    prom_yml = str((repo_root / "ops/prometheus/prometheus.yml").resolve())
    alerts_dir = str((repo_root / "ops/alerts").resolve())
    am_yml = str((repo_root / "ops/alertmanager/alertmanager.yml").resolve())
    tools_dir = str((repo_root / "tools").resolve())

    with Network() as net:
        webhook_box = (
            DockerContainer("python:3.12-slim")
            .with_network(net)
            .with_network_aliases("alert-webhook")
            .with_volume_mapping(tools_dir, "/app/tools", "ro")
            .with_exposed_ports(9095)
            .with_command("python /app/tools/alert_webhook.py --port 9095")
            .waiting_for(HttpWaitStrategy(9095, "/").for_status_code(200))
        )
        am_box = (
            DockerContainer("prom/alertmanager:v0.27.0")
            .with_network(net)
            .with_network_aliases("alertmanager")
            .with_volume_mapping(am_yml, "/etc/alertmanager/alertmanager.yml", "ro")
            .with_exposed_ports(9093)
            .with_command("--config.file=/etc/alertmanager/alertmanager.yml --storage.path=/tmp/am")
            .waiting_for(HttpWaitStrategy(9093, "/-/ready").for_status_code(200))
        )
        prom_box = (
            DockerContainer("prom/prometheus:v2.55.1")
            .with_network(net)
            .with_network_aliases("prometheus")
            .with_volume_mapping(prom_yml, "/etc/prometheus/prometheus.yml", "ro")
            .with_volume_mapping(alerts_dir, "/etc/prometheus/alerts", "ro")
            .with_exposed_ports(9090)
            .with_command(
                "--config.file=/etc/prometheus/prometheus.yml "
                "--enable-feature=exemplar-storage "
                "--storage.tsdb.path=/tmp/prom"
            )
            .waiting_for(HttpWaitStrategy(9090, "/-/ready").for_status_code(200))
        )

        with webhook_box, am_box, prom_box:
            prom_url = (
                f"http://{prom_box.get_container_host_ip()}:{prom_box.get_exposed_port(9090)}"
            )
            am_url = f"http://{am_box.get_container_host_ip()}:{am_box.get_exposed_port(9093)}"
            webhook_url = (
                f"http://{webhook_box.get_container_host_ip()}:{webhook_box.get_exposed_port(9095)}"
            )

            # Confirm live Prometheus loaded all Section 4.2 rule definitions cleanly.
            rules_resp = httpx.get(f"{prom_url}/api/v1/rules", timeout=10.0)
            assert rules_resp.status_code == 200
            groups = rules_resp.json()["data"]["groups"]
            loaded_alerts = {
                rule["name"]
                for grp in groups
                for rule in grp.get("rules", [])
                if rule.get("type") == "alerting"
            }
            for name in REQUIRED_ALERT_NAMES:
                assert name in loaded_alerts

            # Provoke metrics + push alerts through real Alertmanager -> webhook delivery.
            prove_alerts(alertmanager_url=am_url, json_out=None)

            delivered_names: set[str] = set()
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                resp = httpx.get(webhook_url, timeout=5.0)
                if resp.status_code == 200:
                    for batch in resp.json().get("captured", []):
                        for alert in batch.get("alerts", []):
                            alert_name = alert.get("labels", {}).get("alertname")
                            if isinstance(alert_name, str):
                                delivered_names.add(alert_name)
                    if set(REQUIRED_ALERT_NAMES).issubset(delivered_names):
                        break
                time.sleep(0.5)

            assert set(REQUIRED_ALERT_NAMES).issubset(delivered_names), (
                f"Missing Alertmanager webhook alerts: "
                f"{set(REQUIRED_ALERT_NAMES) - delivered_names}"
            )
            _ = UUID(int=0)
