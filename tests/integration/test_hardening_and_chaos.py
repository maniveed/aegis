"""Container integration tests covering Phase 08 rate limits, WFQ, idempotency, audit & chaos."""

import asyncio
import math
import time
from collections.abc import AsyncGenerator
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select, text
from sqlalchemy.exc import ProgrammingError
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer
from tools.prover.transport import StreamingASGITransport
from tools.seed.seed_tenants import seed_colliding_tenants

from aegis import cli
from aegis.core.config import Settings
from aegis.core.errors import ErrorCode
from aegis.core.tenancy import tenant_session_scope
from aegis.cost.rating import rate_pending_usage_events, record_usage_event
from aegis.db.engine import build_async_engine, build_runtime_engine, build_session_factory
from aegis.db.models import AuditLog, CostLedger, IngestJob, UsageEvent
from aegis.llm.mock import MockLLMProvider
from aegis.llm.router import LLMRouter
from aegis.llm.types import (
    LLMChunk,
    LLMRequest,
    LLMResponse,
    ProviderCapabilities,
    ProviderError,
)
from aegis.main import create_app


def _p99_ms(samples_ms: list[float]) -> float:
    ordered = sorted(samples_ms)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.99 * len(ordered)) - 1))
    return ordered[idx]


class _LatencyMockProvider:
    """Mock provider sleeping deterministically to simulate upstream LLM latency."""

    name = "mock"
    capabilities = ProviderCapabilities(
        streaming=True,
        embeddings=True,
        max_context_tokens=16384,
        cost_tier="low",
    )

    def __init__(self, *, latency_seconds: float = 0.15) -> None:
        self._inner = MockLLMProvider(mode="echo")
        self._latency = latency_seconds

    def count_tokens(self, text: str) -> int:
        return self._inner.count_tokens(text)

    async def complete(self, req: LLMRequest) -> LLMResponse:
        await asyncio.sleep(self._latency)
        return await self._inner.complete(req)

    async def stream(self, req: LLMRequest) -> AsyncGenerator[LLMChunk, None]:
        async for chunk in self._inner.stream(req):
            yield chunk

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return await self._inner.embed(texts)


class _FailingPrimaryProvider:
    """Test double failing complete() while tracking stream cancellation cleanup."""

    name = "failing-primary"
    capabilities = ProviderCapabilities(
        streaming=True,
        embeddings=False,
        max_context_tokens=16384,
        cost_tier="low",
    )

    def __init__(self) -> None:
        self.stream_closed = False

    def count_tokens(self, text: str) -> int:
        return max(1, len(text.split()))

    async def complete(self, req: LLMRequest) -> LLMResponse:
        _ = req
        raise ProviderError("Simulated upstream outage")

    async def stream(self, req: LLMRequest) -> AsyncGenerator[LLMChunk, None]:
        _ = req
        try:
            yield LLMChunk(delta="partial ", done=False, provider=self.name, model="fail-1")
            await asyncio.sleep(5.0)
        finally:
            self.stream_closed = True

    async def embed(self, texts: list[str]) -> list[list[float]]:
        raise ProviderError("No embeddings on failing primary")


@pytest.mark.integration
async def test_phase_08_idempotency_limits_security_and_audit_tamper(tmp_path: Path) -> None:
    """Verify security headers, Idempotency-Key zero double-charge, 429s, Merkle & tamper CLI."""
    worm_dir = tmp_path / "worm"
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
            max_json_depth=8,
            audit_worm_backend="local",
            audit_worm_local_dir=str(worm_dir),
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
            orbit_hdr = {"Authorization": f"Bearer {orbit.admin_api_key}"}
            plat_hdr = {"Authorization": f"Bearer {seeded.platform_admin_api_key}"}

            app = create_app(settings)
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=StreamingASGITransport(app=app),
                    base_url="http://testserver",
                ) as api,
            ):
                # 1. Security headers + JSON nesting depth guard.
                health = await api.get("/v1/healthz")
                assert health.status_code == 200
                assert health.headers["x-content-type-options"] == "nosniff"
                assert health.headers["x-frame-options"] == "DENY"
                assert health.headers["referrer-policy"] == "no-referrer"
                assert health.headers["cache-control"] == "no-store"
                assert "object-src 'none'" in health.headers["content-security-policy"]

                nested: dict[str, object] = {"leaf": 1}
                for _ in range(10):
                    nested = {"wrap": nested}
                deep_resp = await api.post("/v1/chat", headers=orbit_hdr, json=nested)
                assert deep_resp.status_code == 422
                assert "nesting depth" in deep_resp.json()["detail"]

                # 2. Idempotency-Key replays exact response with 0 extra charges or conflicts!
                idem_hdr = {**orbit_hdr, "Idempotency-Key": "p08-chat-replay-1"}
                r1 = await api.post(
                    "/v1/chat",
                    headers=idem_hdr,
                    json={"query": "Summarize clinic check-in.", "model_alias": "fast"},
                )
                assert r1.status_code == 200, r1.text
                r2 = await api.post(
                    "/v1/chat",
                    headers=idem_hdr,
                    json={"query": "Summarize clinic check-in.", "model_alias": "fast"},
                )
                assert r2.status_code == 200
                assert r2.headers.get("x-idempotency-replayed") == "true"
                assert r2.json()["message_id"] == r1.json()["message_id"]

                # Mismatched body on same Idempotency-Key raises 409 CONFLICT.
                r_conflict = await api.post(
                    "/v1/chat",
                    headers=idem_hdr,
                    json={"query": "Different body!", "model_alias": "fast"},
                )
                assert r_conflict.status_code == 409
                assert r_conflict.json()["code"] == ErrorCode.CONFLICT

                # Replay rate-now + check ledger count == strictly 1 charge row for that chat.
                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as sess:
                    await rate_pending_usage_events(sess)
                    ev_cnt = int(
                        (
                            await sess.execute(
                                select(func.count())
                                .select_from(UsageEvent)
                                .where(UsageEvent.request_id == "idem:p08-chat-replay-1")
                            )
                        ).scalar_one()
                    )
                    assert ev_cnt == 1
                    ledger_cnt = int(
                        (
                            await sess.execute(
                                select(func.count())
                                .select_from(CostLedger)
                                .where(CostLedger.entry_kind == "charge")
                            )
                        ).scalar_one()
                    )
                    assert ledger_cnt == 1

                # Idempotency across other mutating endpoints (API keys & documents).
                k_hdr = {**orbit_hdr, "Idempotency-Key": "p08-key-replay-1"}
                k1 = await api.post("/v1/api-keys", headers=k_hdr, json={"name": "idem-k"})
                k2 = await api.post("/v1/api-keys", headers=k_hdr, json={"name": "idem-k"})
                assert k1.status_code == 201
                assert k2.status_code == 201 and k2.headers.get("x-idempotency-replayed") == "true"
                assert k1.json()["id"] == k2.json()["id"]

                # 3. Tight per-tenant RPM limit triggers Redis Lua 429 RATE_LIMITED cleanly.
                rl_put = await api.put(
                    "/v1/usage/rate-limits",
                    headers=orbit_hdr,
                    json={
                        "rpm_limit": 2,
                        "tpm_limit": 50000,
                        "burst_pct": 100,
                        "wfq_weight": 100,
                        "concurrent_llm_limit": 4,
                    },
                )
                assert rl_put.status_code == 200
                statuses: list[int] = []
                for idx in range(4):
                    sr = await api.post(
                        "/v1/search",
                        headers=orbit_hdr,
                        json={"query": f"clinic check-in hours {idx}"},
                    )
                    statuses.append(sr.status_code)
                    if sr.status_code == 429:
                        assert "retry-after" in sr.headers
                assert 429 in statuses

                # 4. Audit chain verification + WORM Merkle anchor + tamper detection + CLI.
                anchor_resp = await api.post("/v1/platform/audit/anchor", headers=plat_hdr)
                assert anchor_resp.status_code == 200, anchor_resp.text
                anchor_json = anchor_resp.json()
                assert anchor_json["leaf_count"] >= 2
                assert await asyncio.to_thread(Path(anchor_json["worm_uri"]).exists)

                v_plat = await api.post("/v1/platform/audit/verify", headers=plat_hdr)
                assert v_plat.status_code == 200
                assert v_plat.json()["valid"] is True

                # Runtime role CANNOT update or delete audit rows or anchors directly.
                async with app.state.aegis.session_factory() as raw_sess:
                    with pytest.raises(ProgrammingError):
                        await raw_sess.execute(text("UPDATE app.audit_log SET action = 'hacked'"))
                async with app.state.aegis.platform_session_factory() as plat_sess:
                    with pytest.raises(ProgrammingError):
                        await plat_sess.execute(text("DELETE FROM platform.audit_merkle_anchors"))

                # Superuser/migrator bypass simulates insider DB tamper on row seq=1 for Orbit.
                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as sess:
                    first_row = (
                        (await sess.execute(select(AuditLog).order_by(AuditLog.seq.asc()).limit(1)))
                        .scalars()
                        .first()
                    )
                    assert first_row is not None
                    tampered_id = first_row.id
                    tampered_seq = int(first_row.seq)

                async with admin_engine.begin() as conn:
                    await conn.execute(
                        text("UPDATE app.audit_log SET action = 'insider.tampered' WHERE id = :id"),
                        {"id": tampered_id},
                    )

                broken_resp = await api.post("/v1/audit/verify", headers=orbit_hdr)
                assert broken_resp.status_code == 200
                broken_body = broken_resp.json()
                assert broken_body["valid"] is False
                assert broken_body["first_broken_seq"] == tampered_seq
                assert broken_body["first_broken_id"] == str(tampered_id)

                metrics_resp = await api.get("/metrics")
                assert "aegis_audit_verify_failures_total 1.0" in metrics_resp.text
                assert "aegis_limiter_rejections_total" in metrics_resp.text

                # CLI `aegis audit verify` exits non-zero when pointed at tampered DB.
                monkey_env_vars = {
                    "AEGIS_DATABASE_URL": database_url,
                    "AEGIS_APP_DB_PASSWORD": settings.app_db_password.get_secret_value(),
                    "AEGIS_PLATFORM_DB_PASSWORD": settings.platform_db_password.get_secret_value(),
                    "AEGIS_REDIS_URL": redis_url,
                    "AEGIS_AUDIT_WORM_LOCAL_DIR": str(worm_dir),
                }
                import os

                from aegis.core.config import get_settings

                prev_env = {k: os.environ.get(k) for k in monkey_env_vars}
                os.environ.update(monkey_env_vars)
                get_settings.cache_clear()
                try:
                    exit_code = await asyncio.to_thread(
                        cli.main,
                        ["audit", "verify", "--tenant", "orbit"],
                    )
                    assert exit_code == 1
                finally:
                    for k, v in prev_env.items():
                        if v is None:
                            os.environ.pop(k, None)
                        else:
                            os.environ[k] = v
                    get_settings.cache_clear()
        finally:
            await app_engine.dispose()
            await admin_engine.dispose()


@pytest.mark.integration
async def test_phase_08_noisy_neighbor_10x_flood_p99_under_10pct() -> None:
    """Under a 10x flood from Tenant A, Tenant B chat p99 latency shifts less than 10%."""
    with (
        PostgresContainer("pgvector/pgvector:pg16", driver="asyncpg") as pg,
        RedisContainer("redis:7-alpine") as redis_box,
    ):
        database_url = pg.get_connection_url()
        redis_url = (
            f"redis://{redis_box.get_container_host_ip()}:"
            f"{redis_box.get_exposed_port(redis_box.port)}/0"
        )
        alembic_cfg = Config("alembic.ini")
        alembic_cfg.set_main_option("sqlalchemy.url", database_url)
        await asyncio.to_thread(command.upgrade, alembic_cfg, "head")

        settings = Settings(
            env="ci",
            database_url=database_url,
            redis_url=redis_url,
            llm_bulkhead_max_concurrency=6,
            wfq_max_queue_size=128,
            rate_limit_burst_multiplier=1.0,
        )
        admin_engine = build_async_engine(settings)
        app_engine = build_runtime_engine(settings)
        try:
            seeded = await seed_colliding_tenants(
                admin_engine=admin_engine,
                app_engine=app_engine,
                settings=settings,
            )
            orbit_admin_hdr = {"Authorization": f"Bearer {seeded.orbit.admin_api_key}"}
            vertex_admin_hdr = {"Authorization": f"Bearer {seeded.vertex.admin_api_key}"}
            orbit_hdr = {"Authorization": f"Bearer {seeded.orbit.analyst_api_key}"}
            vertex_hdr = {"Authorization": f"Bearer {seeded.vertex.analyst_api_key}"}

            latency_router = LLMRouter(
                providers={"mock": _LatencyMockProvider(latency_seconds=1.0)},
                default_provider="mock",
            )
            app = create_app(settings, llm_router=latency_router)
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=StreamingASGITransport(app=app),
                    base_url="http://testserver",
                ) as api,
            ):
                await api.put(
                    "/v1/usage/rate-limits",
                    headers=orbit_admin_hdr,
                    json={
                        "rpm_limit": 5,
                        "tpm_limit": 100_000,
                        "burst_pct": 100,
                        "wfq_weight": 50,
                        "concurrent_llm_limit": 1,
                    },
                )
                await api.put(
                    "/v1/usage/rate-limits",
                    headers=vertex_admin_hdr,
                    json={
                        "rpm_limit": 200,
                        "tpm_limit": 500_000,
                        "burst_pct": 150,
                        "wfq_weight": 300,
                        "concurrent_llm_limit": 4,
                    },
                )

                # Warm up pipelines/engines once before baseline timing.
                warm = await api.post(
                    "/v1/chat",
                    headers=vertex_hdr,
                    json={"query": "Warmup clinic question.", "model_alias": "fast"},
                )
                assert warm.status_code == 200

                baseline_latencies: list[float] = []
                for idx in range(10):
                    t0 = time.perf_counter()
                    r = await api.post(
                        "/v1/chat",
                        headers=vertex_hdr,
                        json={"query": f"Baseline vertex query {idx}.", "model_alias": "fast"},
                    )
                    assert r.status_code == 200
                    baseline_latencies.append((time.perf_counter() - t0) * 1000.0)
                baseline_p99 = _p99_ms(baseline_latencies)

                # Flood Tenant A at 10x quota (10 concurrent flooders x 5 requests = 50 vs quota=5).
                flood_statuses: list[int] = []
                flooded_latencies: list[float] = []

                async def _orbit_flood_worker(worker_id: int) -> None:
                    for step in range(5):
                        resp = await api.post(
                            "/v1/chat",
                            headers=orbit_hdr,
                            json={
                                "query": f"Noisy flood {worker_id}-{step}",
                                "model_alias": "fast",
                            },
                        )
                        flood_statuses.append(resp.status_code)

                async def _vertex_steady() -> None:
                    for idx in range(10):
                        t0 = time.perf_counter()
                        resp = await api.post(
                            "/v1/chat",
                            headers=vertex_hdr,
                            json={"query": f"Steady vertex query {idx}.", "model_alias": "fast"},
                        )
                        assert resp.status_code == 200
                        flooded_latencies.append((time.perf_counter() - t0) * 1000.0)

                await asyncio.gather(
                    _vertex_steady(),
                    *(_orbit_flood_worker(w) for w in range(10)),
                )
                flooded_p99 = _p99_ms(flooded_latencies)
                assert flood_statuses.count(429) >= 45
                assert flooded_p99 <= baseline_p99 * 1.10, (
                    f"Vertex p99 degraded too far: baseline={baseline_p99:.1f}ms, "
                    f"flooded={flooded_p99:.1f}ms"
                )
        finally:
            await app_engine.dispose()
            await admin_engine.dispose()


@pytest.mark.integration
async def test_phase_08_section_5_6_chaos_suite() -> None:
    """Exercise Section 5.6 chaos: Redis pause fallback, provider failover, replay, poison doc."""
    with (
        PostgresContainer("pgvector/pgvector:pg16", driver="asyncpg") as pg,
        RedisContainer("redis:7-alpine") as redis_box,
    ):
        database_url = pg.get_connection_url()
        redis_url = (
            f"redis://{redis_box.get_container_host_ip()}:"
            f"{redis_box.get_exposed_port(redis_box.port)}/0"
        )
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

            failing = _FailingPrimaryProvider()
            fallback_mock = MockLLMProvider(mode="echo")
            chaos_router = LLMRouter(
                providers={"failing": failing, "mock": fallback_mock},
                default_provider="failing",
                fallback_provider="mock",
                max_attempts_per_provider=1,
                circuit_failure_threshold=1,
            )
            app = create_app(settings, llm_router=chaos_router)
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=StreamingASGITransport(app=app),
                    base_url="http://testserver",
                ) as api,
            ):
                # Chaos 1 & 2: Pause Redis container AND fail primary provider simultaneously.
                docker_redis = redis_box.get_wrapped_container()
                docker_redis.pause()
                try:
                    chat_res = await api.post(
                        "/v1/chat",
                        headers=orbit_hdr,
                        json={"query": "Does clinic operate Sundays?", "model_alias": "fast"},
                    )
                    assert chat_res.status_code == 200, chat_res.text
                    assert chat_res.json()["fallback_used"] is True
                    assert chat_res.json()["provider"] == "mock"

                    metrics_text = (await api.get("/metrics")).text
                    assert "aegis_limiter_fallback_active 1.0" in metrics_text

                    # Isolation stays fail-closed (404) even while Redis is down!
                    idor = await api.get(f"/v1/documents/{vertex.doc_id}", headers=orbit_hdr)
                    assert idor.status_code == 404
                finally:
                    docker_redis.unpause()

                # Breaker for 'failing' stays open; fallback handles subsequent calls cleanly.
                open_res = await chaos_router.complete(
                    LLMRequest(messages=(), system_prompt="sys", request_id="breaker-open-check")
                )
                assert open_res.fallback_used is True and open_res.provider == "mock"

                # Chaos 2b: Stream cancellation closes upstream generator cleanly.
                cancel_router = LLMRouter(
                    providers={"failing": failing, "mock": fallback_mock},
                    default_provider="failing",
                    fallback_provider="mock",
                    max_attempts_per_provider=1,
                )
                gen = cancel_router.stream(
                    LLMRequest(messages=(), system_prompt="sys", stream=True, request_id="cancel-1")
                )
                first_chunk = await gen.__anext__()
                assert first_chunk.delta == "partial "
                await gen.aclose()
                assert failing.stream_closed is True

                # Chaos 3: Outbox replay idempotency under DB duplicate request_id.
                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as sess:
                    id1 = await record_usage_event(
                        sess,
                        request_id="chaos-outbox-1",
                        feature="chat",
                        provider="mock",
                        model="mock-fast",
                        tokens_in=50,
                        tokens_out=25,
                    )
                    id2 = await record_usage_event(
                        sess,
                        request_id="chaos-outbox-1",
                        feature="chat",
                        provider="mock",
                        model="mock-fast",
                        tokens_in=50,
                        tokens_out=25,
                    )
                    assert id1 is not None and id2 is None
                    rated = await rate_pending_usage_events(sess)
                    assert rated >= 1

                # Chaos 4: Poison corrupt PDF enters failed dead-letter job cleanly without loop.
                poison_resp = await api.post(
                    "/v1/documents",
                    headers={**orbit_hdr, "Authorization": f"Bearer {orbit.admin_api_key}"},
                    files={
                        "file": ("corrupt.pdf", b"%PDF-corrupt-binary-garbage", "application/pdf")
                    },
                    data={"title": "Poison Document"},
                )
                assert poison_resp.status_code == 202
                poison_body = poison_resp.json()
                assert poison_body["status"] == "failed"
                job_id = UUID(poison_body["job_id"])
                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as sess:
                    job = (
                        await sess.execute(select(IngestJob).where(IngestJob.id == job_id))
                    ).scalar_one()
                    assert job.status == "failed"
                    assert job.error_code is not None
        finally:
            await app_engine.dispose()
            await admin_engine.dispose()
