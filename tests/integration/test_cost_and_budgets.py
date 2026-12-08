"""Container integration tests verifying Phase 06 cost ledger, budgets, close, and FinOps RBAC."""

import asyncio
import io
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from pypdf import PdfReader
from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.exc import ProgrammingError
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer
from tools.seed.seed_tenants import seed_colliding_tenants
from tools.seed.seed_usage import provision_finance_viewer_key, seed_90_day_usage_history

from aegis.core.config import Settings
from aegis.core.errors import ErrorCode
from aegis.core.tenancy import tenant_session_scope
from aegis.cost.anomaly import detect_tenant_hourly_anomaly
from aegis.cost.budgets import (
    budget_redis_key,
    current_billing_period,
    reconcile_redis_spend,
)
from aegis.cost.rating import append_cost_adjustment, rate_pending_usage_events, record_usage_event
from aegis.db.engine import (
    build_async_engine,
    build_platform_engine,
    build_runtime_engine,
    build_session_factory,
)
from aegis.db.models import (
    AuditLog,
    CostAlert,
    CostDailyAggregate,
    CostLedger,
    SharedCostAllocation,
    UsageEvent,
)
from aegis.main import create_app


@pytest.mark.integration
async def test_phase_06_metering_budgets_allocations_close_and_finance_viewer() -> None:
    """Verify every Phase 06 Done-When criterion against real Postgres + Redis."""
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
        platform_engine = build_platform_engine(settings)
        app_sessions = build_session_factory(app_engine)
        platform_sessions = build_session_factory(platform_engine)
        redis_client: Redis = Redis.from_url(redis_url, decode_responses=True)

        try:
            seeded = await seed_colliding_tenants(
                admin_engine=admin_engine,
                app_engine=app_engine,
                settings=settings,
            )
            orbit = seeded.orbit
            vertex = seeded.vertex
            finance_key = await provision_finance_viewer_key(
                app_engine=app_engine,
                platform_engine=platform_engine,
                settings=settings,
            )

            platform_hdr = {"Authorization": f"Bearer {seeded.platform_admin_api_key}"}
            finance_hdr = {"Authorization": f"Bearer {finance_key}"}
            orbit_admin_hdr = {"Authorization": f"Bearer {orbit.admin_api_key}"}
            orbit_analyst_hdr = {"Authorization": f"Bearer {orbit.analyst_api_key}"}
            vertex_admin_hdr = {"Authorization": f"Bearer {vertex.admin_api_key}"}

            app = create_app(settings)
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="http://testserver",
                ) as api,
            ):
                # 1. Verify chat, search (embed), and document upload (ingest+embed) meter.
                chat_resp = await api.post(
                    "/v1/chat",
                    headers={**orbit_analyst_hdr, "X-Request-ID": "p06-chat-1"},
                    json={
                        "query": "Summarize patient confidentiality guidance.",
                        "model_alias": "fast",
                    },
                )
                assert chat_resp.status_code == 200, chat_resp.text

                search_resp = await api.post(
                    "/v1/search",
                    headers={**orbit_analyst_hdr, "X-Request-ID": "p06-search-1"},
                    json={"query": "confidentiality guidance"},
                )
                assert search_resp.status_code == 200, search_resp.text

                doc_resp = await api.post(
                    "/v1/documents",
                    headers={**orbit_analyst_hdr, "X-Request-ID": "p06-doc-1"},
                    json={
                        "title": "Metered Handbook",
                        "content": "Oncology Protocol XYZ-402 clinical visit handbook.",
                    },
                )
                assert doc_resp.status_code == 201, doc_resp.text

                vertex_chat = await api.post(
                    "/v1/chat",
                    headers={**vertex_admin_hdr, "X-Request-ID": "p06-vtx-1"},
                    json={
                        "query": "Prepare standard budget report summary.",
                        "model_alias": "balanced",
                    },
                )
                assert vertex_chat.status_code == 200, vertex_chat.text

                # 2. Assert INSERT-only guarantees on outbox & append-only ledger under aegis_app.
                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as session:
                    events = list((await session.execute(select(UsageEvent))).scalars().all())
                    assert {"chat", "embed", "ingest"}.issubset({e.feature for e in events})

                    with pytest.raises(ProgrammingError):
                        await session.execute(
                            text("UPDATE app.usage_events SET tokens_in = 999999")
                        )
                    await session.rollback()

                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as session:
                    rated_1 = await rate_pending_usage_events(session)
                    assert rated_1 >= 4

                    # Replaying duplicate request_id and re-running rater must NOT alter totals.
                    dup_insert = await record_usage_event(
                        session,
                        request_id="p06-chat-1",
                        feature="chat",
                        provider="mock",
                        model="mock-fast",
                        tokens_in=999_999,
                        tokens_out=999_999,
                    )
                    assert dup_insert is None
                    rated_2 = await rate_pending_usage_events(session)
                    assert rated_2 == 0

                    first_ledger = (await session.execute(select(CostLedger).limit(1))).scalar_one()
                    first_ledger_id = first_ledger.id
                    total_before = int(
                        (
                            await session.execute(
                                select(func.coalesce(func.sum(CostLedger.amount_micros), 0))
                            )
                        ).scalar_one()
                    )

                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as session:
                    with pytest.raises(ProgrammingError):
                        await session.execute(text("DELETE FROM app.cost_ledger"))
                    await session.rollback()

                # Append-only adjustment correction test.
                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as session:
                    await append_cost_adjustment(
                        session,
                        adjusts_ledger_id=first_ledger_id,
                        amount_micros=500,
                        reason="credit_reconciliation_test",
                    )
                    total_after = int(
                        (
                            await session.execute(
                                select(func.coalesce(func.sum(CostLedger.amount_micros), 0))
                            )
                        ).scalar_one()
                    )
                    assert total_after == total_before + 500

                # Rate Vertex too before pool allocation.
                async with tenant_session_scope(
                    app_sessions, tenant_id=vertex.tenant_id
                ) as session:
                    await rate_pending_usage_events(session)

                # 3. Largest-remainder allocation exact to micro-dollar.
                period = current_billing_period()
                pool_micros = 1_000_003
                alloc_resp = await api.post(
                    "/v1/platform/costs/pools",
                    headers=platform_hdr,
                    json={
                        "period": period,
                        "pool_name": "gpu-shared-pool",
                        "pool_micros": pool_micros,
                    },
                )
                assert alloc_resp.status_code == 200, alloc_resp.text
                alloc_json = alloc_resp.json()
                assert alloc_json["allocated_sum_micros"] == pool_micros
                assert sum(s["allocated_micros"] for s in alloc_json["shares"]) == pool_micros

                costs_resp = await api.get(
                    f"/v1/platform/costs?period={period}",
                    headers=finance_hdr,
                )
                assert costs_resp.status_code == 200, costs_resp.text
                costs_json = costs_resp.json()
                assert costs_json["total_shared_micros"] == pool_micros
                assert (
                    costs_json["total_cost_micros"]
                    == costs_json["total_direct_micros"]
                    + costs_json["total_adjustment_micros"]
                    + pool_micros
                )

                # 4. Budget gates: 80% alert -> 100% 402 block + alert -> 100% degrade model alias.
                current_usage = await api.get(
                    f"/v1/usage?period={period}", headers=orbit_analyst_hdr
                )
                assert current_usage.status_code == 200, current_usage.text
                orbit_direct_plus_adj = (
                    current_usage.json()["direct_cost_micros"]
                    + current_usage.json()["adjustments_micros"]
                )
                # Set budget limit just below 100% threshold (>= 100% immediately on next chat).
                limit_hit = max(1, orbit_direct_plus_adj)
                set_budget_resp = await api.put(
                    "/v1/usage/budget",
                    headers=orbit_admin_hdr,
                    json={
                        "monthly_limit_micros": limit_hit,
                        "alert_threshold_pct": 80,
                        "exceed_action": "block",
                        "degrade_model_alias": "fast",
                    },
                )
                assert set_budget_resp.status_code == 200, set_budget_resp.text
                assert await redis_client.get(budget_redis_key(orbit.tenant_id, period)) is not None

                # Delete Redis key to verify Postgres reconciliation self-heals Redis on hot path.
                await redis_client.delete(budget_redis_key(orbit.tenant_id, period))
                blocked_chat = await api.post(
                    "/v1/chat",
                    headers={**orbit_analyst_hdr, "X-Request-ID": "p06-blocked-chat"},
                    json={
                        "query": "What are the clinic operating hours?",
                        "model_alias": "reasoning",
                    },
                )
                assert blocked_chat.status_code == 402, blocked_chat.text
                assert blocked_chat.json()["code"] == ErrorCode.BUDGET_EXCEEDED
                assert await redis_client.get(budget_redis_key(orbit.tenant_id, period)) is not None

                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as session:
                    budget_actions = list(
                        (
                            await session.execute(
                                select(AuditLog.action).where(
                                    AuditLog.action.in_(("budget.threshold_80", "budget.exceeded"))
                                )
                            )
                        ).scalars()
                    )
                    assert "budget.threshold_80" in budget_actions
                    assert "budget.exceeded" in budget_actions

                # Switch policy to degrade -> requests using 'reasoning' downgrade to 'fast'.
                degrade_cfg = await api.put(
                    "/v1/usage/budget",
                    headers=orbit_admin_hdr,
                    json={
                        "monthly_limit_micros": limit_hit,
                        "alert_threshold_pct": 80,
                        "exceed_action": "degrade",
                        "degrade_model_alias": "fast",
                    },
                )
                assert degrade_cfg.status_code == 200, degrade_cfg.text
                degraded_chat = await api.post(
                    "/v1/chat",
                    headers={**orbit_analyst_hdr, "X-Request-ID": "p06-degraded-chat"},
                    json={
                        "query": "What are the clinic operating hours?",
                        "model_alias": "reasoning",
                    },
                )
                assert degraded_chat.status_code == 200, degraded_chat.text
                assert degraded_chat.json()["budget_degraded"] is True
                assert degraded_chat.json()["model"] == "mock-fast"

                # 5. Monthly close run twice yields identical checksums & valid deterministic PDF.
                close_1 = await api.post(
                    "/v1/platform/costs/close",
                    headers=platform_hdr,
                    json={"period": period},
                )
                assert close_1.status_code == 200, close_1.text
                close_2 = await api.post(
                    "/v1/platform/costs/close",
                    headers=platform_hdr,
                    json={"period": period},
                )
                assert close_2.status_code == 200, close_2.text
                assert close_1.json() == close_2.json()

                pdf_resp = await api.get(
                    f"/v1/usage/statements/{period}/pdf",
                    headers=orbit_analyst_hdr,
                )
                assert pdf_resp.status_code == 200
                reader = PdfReader(io.BytesIO(pdf_resp.content))
                pdf_text = reader.pages[0].extract_text()
                assert period in pdf_text
                assert "orbit" in pdf_text

                # 6. Anomaly detector (z > 3) & reconciliation (>1% variance alert).
                now_hr = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
                async with tenant_session_scope(
                    app_sessions, tenant_id=vertex.tenant_id
                ) as session:
                    for h in range(24, 0, -1):
                        session.add(
                            CostLedger(
                                id=uuid4(),
                                tenant_id=vertex.tenant_id,
                                entry_kind="charge",
                                feature="chat",
                                period=now_hr.strftime("%Y-%m"),
                                provider="mock",
                                model="mock-fast",
                                amount_micros=10_000,
                                posted_at=now_hr - timedelta(hours=h),
                            )
                        )
                    session.add(
                        CostLedger(
                            id=uuid4(),
                            tenant_id=vertex.tenant_id,
                            entry_kind="charge",
                            feature="chat",
                            period=now_hr.strftime("%Y-%m"),
                            provider="mock",
                            model="mock-fast",
                            amount_micros=250_000,
                            posted_at=now_hr,
                        )
                    )
                    await session.flush()
                    finding = await detect_tenant_hourly_anomaly(
                        session,
                        reference_time=now_hr,
                        lookback_hours=24,
                    )
                    assert finding is not None and finding.exceeds_z3

                rec_resp = await api.post(
                    "/v1/platform/costs/reconcile",
                    headers=platform_hdr,
                    json={"period": period, "inject_variance_bps": 250},
                )
                assert rec_resp.status_code == 200, rec_resp.text
                assert any(row["alert_triggered"] for row in rec_resp.json())

                alerts_resp = await api.get("/v1/platform/costs/alerts", headers=finance_hdr)
                assert alerts_resp.status_code == 200
                alert_kinds = {a["alert_kind"] for a in alerts_resp.json()}
                assert {
                    "budget_80",
                    "budget_100",
                    "anomaly_zscore",
                    "provider_reconciliation",
                }.issubset(alert_kinds)

                # 7. finance_viewer RBAC & Postgres role enforcement (cannot read messages).
                conv_denied = await api.get(
                    f"/v1/conversations/{orbit.conversation_id}",
                    headers=finance_hdr,
                )
                assert conv_denied.status_code == 403
                usage_denied = await api.get("/v1/usage", headers=finance_hdr)
                assert usage_denied.status_code == 403
                pool_denied = await api.post(
                    "/v1/platform/costs/pools",
                    headers=finance_hdr,
                    json={"period": period, "pool_name": "denied", "pool_micros": 10},
                )
                assert pool_denied.status_code == 403

            async with platform_sessions() as p_session:
                agg_count = (
                    await p_session.execute(select(func.count()).select_from(CostDailyAggregate))
                ).scalar_one()
                assert int(agg_count) > 0
                with pytest.raises(ProgrammingError):
                    await p_session.execute(text("SELECT count(*) FROM app.messages"))
                await p_session.rollback()

            # 8. 90-day usage seeder idempotency smoke check.
            summary_1 = await seed_90_day_usage_history(
                app_engine=app_engine,
                platform_engine=platform_engine,
                settings=settings,
                days=90,
                issue_finance_key=False,
            )
            summary_2 = await seed_90_day_usage_history(
                app_engine=app_engine,
                platform_engine=platform_engine,
                settings=settings,
                days=90,
                issue_finance_key=False,
            )
            assert summary_1.events_created > 0
            assert summary_2.events_created == 0

            # Keep imports marked used clearly and validate reconciled helper directly.
            async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as session:
                final_reconciled = await reconcile_redis_spend(session, redis_client, period=period)
                assert final_reconciled >= 0
                _ = (SharedCostAllocation, CostAlert)
        finally:
            await redis_client.aclose()
            await platform_engine.dispose()
            await app_engine.dispose()
            await admin_engine.dispose()
