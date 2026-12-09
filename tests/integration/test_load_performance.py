"""Real PostgreSQL + Redis Testcontainers verification for Phase 10 load & profiling."""

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from alembic import command
from alembic.config import Config
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer
from tools.loadtest.profiler import (
    capture_cprofile_hotspots,
    capture_explain_and_pg_stats,
    compute_ledger_cost_per_1k,
    seed_load_environment,
)
from tools.prover.transport import StreamingASGITransport

from aegis.core.config import Settings
from aegis.llm.mock import MockLLMProvider
from aegis.llm.router import LLMRouter
from aegis.main import create_app


@pytest.mark.integration
async def test_phase_10_load_seeding_explain_cprofile_and_ledger_cost() -> None:
    """Verify load tenant seeding, EXPLAIN (ANALYZE, BUFFERS), cProfile, and ledger 1k cost."""
    with (
        PostgresContainer("pgvector/pgvector:pg16") as pg,
        RedisContainer("redis:7-alpine") as rd,
    ):
        admin_url = pg.get_connection_url(driver="asyncpg")
        sync_url = pg.get_connection_url(driver="psycopg2")
        redis_host = rd.get_container_host_ip()
        redis_port = int(rd.get_exposed_port(6379))
        redis_url = f"redis://{redis_host}:{redis_port}/0"

        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", sync_url)
        command.upgrade(cfg, "head")

        settings = Settings(
            env="ci",
            database_url=admin_url,
            redis_url=redis_url,
            celery_task_always_eager=True,
            telemetry_enabled=False,
            db_pool_size=20,
            db_max_overflow=20,
            llm_bulkhead_max_concurrency=32,
            wfq_max_queue_size=512,
        )

        since_utc = datetime.now(UTC) - timedelta(seconds=5)
        creds = await seed_load_environment(settings)

        # Capture EXPLAIN (ANALYZE, BUFFERS) + round-trip SQL count cleanly against Postgres 16.
        explain_summary, _pg_top = await capture_explain_and_pg_stats(
            settings=settings,
            orbit_tenant_id=creds.orbit_tenant_id,
            label="integration-probe",
        )
        assert explain_summary.execution_ms >= 0.0
        assert explain_summary.sql_round_trips >= 1
        assert "Limit" in explain_summary.plan_text

        # Execute real /v1/chat requests through full 12-stage stack and confirm non-guard tenant.
        router = LLMRouter(
            providers={"mock": MockLLMProvider(mode="echo")},
            default_provider="mock",
        )
        app = create_app(settings, llm_router=router)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=StreamingASGITransport(app=app),
                base_url="http://testserver",
            ) as api,
        ):
            for hdr in (
                {"Authorization": f"Bearer {creds.orbit_api_key}"},
                {"Authorization": f"Bearer {creds.guards_off_api_key}"},
            ):
                r = await api.post(
                    "/v1/chat",
                    headers=hdr,
                    json={"query": "What are Orbit clinic intake hours?", "model_alias": "fast"},
                )
                assert r.status_code == 200, r.text

        # Profile hot path via cProfile under concurrent requests.
        hotspots = await capture_cprofile_hotspots(
            settings=settings,
            orbit_api_key=creds.orbit_api_key,
            requests_count=8,
        )
        assert len(hotspots) >= 3

        # Rate and verify exact integer cost per 1,000 requests directly from app.cost_ledger.
        req_count, total_micros, per_1k_micros = await compute_ledger_cost_per_1k(
            settings=settings,
            tenant_ids=(creds.orbit_tenant_id, creds.guards_off_tenant_id),
            since_utc=since_utc,
        )
        assert req_count >= 10
        assert isinstance(total_micros, int)
        assert isinstance(per_1k_micros, int)
        assert total_micros > 0
        assert per_1k_micros > 0
