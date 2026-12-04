"""Integration test exercising /v1/readyz against real Postgres and Redis containers."""

import asyncio

import httpx
import pytest
from alembic import command
from alembic.config import Config
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer

from aegis.core.config import Settings
from aegis.main import create_app


@pytest.mark.integration
async def test_readyz_with_real_postgres_and_redis_containers() -> None:
    """Verify Alembic baseline migration and /v1/readyz succeed against real Testcontainers."""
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
        )
        app = create_app(settings)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client,
        ):
            resp = await client.get("/v1/readyz")

        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ready",
            "checks": {"postgres": "ok", "redis": "ok"},
        }
