"""Integration test running the five-moment Phase 12 demo walkthrough against real containers."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from alembic import command
from alembic.config import Config
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer
from tools.seed.demo_walkthrough import run_demo_walkthrough

from aegis.core.config import Settings
from aegis.main import create_app


@pytest.mark.integration
async def test_phase_12_five_moment_demo_walkthrough_end_to_end(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Exercise colliding tenants, 422 injection, canary tripwire, cost ledger, and traces."""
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
            telemetry_enabled=True,
        )
        app = create_app(settings, capture_telemetry_in_memory=True)

        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client,
        ):
            report = await run_demo_walkthrough(
                settings=settings,
                grafana_url=None,
                http_client=client,
            )

        out = capsys.readouterr().out
        assert "ae_live_" not in out
        assert "ae_canary_" not in out

        assert report.orbit_chat_ok is True
        assert report.vertex_chat_ok is True
        assert report.cross_tenant_doc_status == 404
        assert report.injection_blocked_status == 422
        assert len(report.injection_reason_codes) >= 1
        assert report.canary_tripwire_status == 422
        assert "l5.foreign_canary_leak" in report.canary_reason_codes
        assert report.orbit_cost_micros > 0
        assert report.vertex_cost_micros > 0
        assert report.platform_total_cost_micros >= (
            report.orbit_cost_micros + report.vertex_cost_micros
        )
        assert report.ledger_events_rated >= 500
        assert report.trace_request_id != ""
        assert report.metrics_pipeline_present is True
        assert report.metrics_guardrail_blocks_present is True
        assert report.metrics_exemplar_present is True
