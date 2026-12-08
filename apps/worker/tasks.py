"""Tenant-scoped background tasks executed by the Celery worker under FORCE RLS."""

import asyncio
import concurrent.futures
import logging
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import select

from aegis.audit.service import anchor_audit_merkle_platform, verify_audit_platform
from aegis.audit.worm import build_worm_store
from aegis.core.config import Settings, get_settings
from aegis.core.crypto import build_key_provider
from aegis.core.logging import configure_logging
from aegis.core.metrics import get_default_metrics
from aegis.core.telemetry import TelemetryHandle, setup_telemetry
from aegis.core.tenancy import tenant_session_scope
from aegis.cost.allocator import allocate_shared_pool_platform, post_shared_allocations_to_ledgers
from aegis.cost.anomaly import detect_tenant_hourly_anomaly
from aegis.cost.budgets import reconcile_redis_spend
from aegis.cost.rating import rate_pending_usage_events
from aegis.cost.reconcile import generate_synthetic_mock_export, reconcile_provider_export
from aegis.cost.statements import run_monthly_close_for_tenant
from aegis.db.engine import build_platform_engine, build_runtime_engine, build_session_factory
from aegis.db.models import Tenant
from aegis.db.repositories import PiiVaultRepository
from aegis.guard.service import build_guardrail_engine
from aegis.llm.fair_queue import BulkheadPool
from aegis.llm.router import build_llm_router
from aegis.privacy.service import PiiEngine
from aegis.rag.ingest import process_document_ingestion
from worker.celery_app import celery_app

logger = logging.getLogger("aegis.worker.tasks")
_WORKER_TELEMETRY: TelemetryHandle | None = None


def _ensure_worker_telemetry(settings: Settings) -> TelemetryHandle:
    global _WORKER_TELEMETRY
    if _WORKER_TELEMETRY is None:
        _WORKER_TELEMETRY = setup_telemetry(
            service_name=settings.otel_service_name or "aegis-worker",
            service_version=settings.service_version,
            environment=settings.env,
            exporter_endpoint=(
                settings.otel_exporter_endpoint if settings.telemetry_enabled else None
            ),
            capture_in_memory=False,
            instrument_libraries=settings.telemetry_enabled,
        )
    return _WORKER_TELEMETRY


async def _ingest_document_async(
    *,
    tenant_id: str,
    document_id: str,
    job_id: str,
) -> int:
    settings = get_settings()
    configure_logging(level=settings.log_level, service_name="aegis-worker")
    _ensure_worker_telemetry(settings)
    engine = build_runtime_engine(settings)
    session_factory = build_session_factory(engine)
    key_provider = build_key_provider(settings)
    router = build_llm_router(settings)
    pii_engine = PiiEngine(
        spacy_model=settings.pii_spacy_model,
        timeout_seconds=settings.pii_detector_timeout_seconds,
    )
    guardrail_engine = build_guardrail_engine(settings, pii_engine=pii_engine)
    try:
        ingest_bulkhead = BulkheadPool(
            name="worker-ingest",
            max_concurrency=settings.ingest_bulkhead_max_concurrency,
            wait_timeout_seconds=settings.wfq_wait_timeout_seconds,
        )
        async with ingest_bulkhead.acquire():
            chunk_count = await process_document_ingestion(
                session_factory=session_factory,
                key_provider=key_provider,
                router=router,
                settings=settings,
                tenant_id=UUID(tenant_id),
                document_id=UUID(document_id),
                job_id=UUID(job_id),
                pii_engine=pii_engine,
                guardrail_engine=guardrail_engine,
            )
        logger.info(
            "document_ingestion_finished",
            extra={
                "tenant_id": tenant_id,
                "document_id": document_id,
                "job_id": job_id,
                "chunk_count": chunk_count,
            },
        )
        return chunk_count
    finally:
        guardrail_engine.close()
        await engine.dispose()


def _run_ingest_document(*, tenant_id: str, document_id: str, job_id: str) -> int:
    """Celery task entrypoint ingesting a single tenant document via opaque UUID references."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            _ingest_document_async(
                tenant_id=tenant_id,
                document_id=document_id,
                job_id=job_id,
            )
        )

    # Eager execution triggered from an existing async loop runs on a clean worker thread.
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            asyncio.run,
            _ingest_document_async(
                tenant_id=tenant_id,
                document_id=document_id,
                job_id=job_id,
            ),
        )
        return future.result()


ingest_document_task: Any = celery_app.task(name="aegis.ingest_document")(_run_ingest_document)


async def _purge_expired_pii_vault_async(
    *,
    tenant_id: str | None = None,
    settings: Settings | None = None,
) -> int:
    resolved_settings = settings or get_settings()
    configure_logging(level=resolved_settings.log_level, service_name="aegis-worker")
    _ensure_worker_telemetry(resolved_settings)
    engine = build_runtime_engine(resolved_settings)
    platform_engine = build_platform_engine(resolved_settings)
    session_factory = build_session_factory(engine)
    platform_factory = build_session_factory(platform_engine)
    deleted_total = 0
    try:
        if tenant_id is not None:
            tenant_ids = [UUID(tenant_id)]
        else:
            async with platform_factory() as p_session:
                rows = (
                    await p_session.execute(select(Tenant.id).where(Tenant.status != "shredded"))
                ).scalars()
                tenant_ids = list(rows)
        for tid in tenant_ids:
            async with tenant_session_scope(session_factory, tenant_id=tid) as t_session:
                deleted_total += await PiiVaultRepository.purge_expired(t_session)
        return deleted_total
    finally:
        await platform_engine.dispose()
        await engine.dispose()


def _run_purge_expired_pii_vault(*, tenant_id: str | None = None) -> int:
    """Celery task purging expired pii_vault entries one tenant context at a time."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_purge_expired_pii_vault_async(tenant_id=tenant_id))

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(
            asyncio.run,
            _purge_expired_pii_vault_async(tenant_id=tenant_id),
        ).result()


purge_expired_pii_vault_task: Any = celery_app.task(name="aegis.purge_expired_pii_vault")(
    _run_purge_expired_pii_vault
)


def _run_in_worker_loop(coro_fn: Any, *args: Any, **kwargs: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro_fn(*args, **kwargs))
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro_fn(*args, **kwargs)).result()


async def _rate_usage_events_async(
    *,
    tenant_id: str | None = None,
    settings: Settings | None = None,
) -> int:
    resolved = settings or get_settings()
    configure_logging(level=resolved.log_level, service_name="aegis-worker")
    _ensure_worker_telemetry(resolved)
    engine = build_runtime_engine(resolved)
    platform_engine = build_platform_engine(resolved)
    session_factory = build_session_factory(engine)
    platform_factory = build_session_factory(platform_engine)
    redis_client: Redis | None = None
    try:
        redis_client = Redis.from_url(resolved.redis_url, decode_responses=True)
    except Exception:
        redis_client = None

    rated_total = 0
    try:
        if tenant_id is not None:
            tenant_ids = [UUID(tenant_id)]
        else:
            async with platform_factory() as p_session:
                tenant_ids = list(
                    (
                        await p_session.execute(
                            select(Tenant.id).where(Tenant.status != "shredded")
                        )
                    ).scalars()
                )
        for tid in tenant_ids:
            async with tenant_session_scope(session_factory, tenant_id=tid) as t_session:
                rated = await rate_pending_usage_events(t_session)
                rated_total += rated
                if rated > 0:
                    await reconcile_redis_spend(t_session, redis_client)
        return rated_total
    finally:
        if redis_client is not None:
            await redis_client.aclose()
        await platform_engine.dispose()
        await engine.dispose()


def _run_rate_usage_events(*, tenant_id: str | None = None) -> int:
    """Celery task rating unrated usage_events into append-only cost_ledger entries."""
    return int(_run_in_worker_loop(_rate_usage_events_async, tenant_id=tenant_id))


rate_usage_events_task: Any = celery_app.task(name="aegis.rate_usage_events")(
    _run_rate_usage_events
)


async def _check_spend_anomalies_async(
    *,
    tenant_id: str | None = None,
    settings: Settings | None = None,
) -> int:
    resolved = settings or get_settings()
    configure_logging(level=resolved.log_level, service_name="aegis-worker")
    _ensure_worker_telemetry(resolved)
    engine = build_runtime_engine(resolved)
    platform_engine = build_platform_engine(resolved)
    session_factory = build_session_factory(engine)
    platform_factory = build_session_factory(platform_engine)
    alerts_triggered = 0
    try:
        if tenant_id is not None:
            tenant_ids = [UUID(tenant_id)]
        else:
            async with platform_factory() as p_session:
                tenant_ids = list(
                    (
                        await p_session.execute(
                            select(Tenant.id).where(Tenant.status != "shredded")
                        )
                    ).scalars()
                )
        for tid in tenant_ids:
            async with tenant_session_scope(session_factory, tenant_id=tid) as t_session:
                finding = await detect_tenant_hourly_anomaly(t_session)
                if finding is not None and finding.exceeds_z3:
                    alerts_triggered += 1
        return alerts_triggered
    finally:
        await platform_engine.dispose()
        await engine.dispose()


def _run_check_spend_anomalies(*, tenant_id: str | None = None) -> int:
    """Celery task running hourly EWMA z-score spend anomaly checks under FORCE RLS."""
    return int(_run_in_worker_loop(_check_spend_anomalies_async, tenant_id=tenant_id))


check_spend_anomalies_task: Any = celery_app.task(name="aegis.check_spend_anomalies")(
    _run_check_spend_anomalies
)


async def _run_monthly_close_async(
    *,
    period: str | None = None,
    pool_micros: int = 0,
    pool_name: str = "shared-infra",
    settings: Settings | None = None,
) -> dict[str, str]:
    resolved = settings or get_settings()
    configure_logging(level=resolved.log_level, service_name="aegis-worker")
    target_period = period or datetime.now(UTC).strftime("%Y-%m")
    engine = build_runtime_engine(resolved)
    platform_engine = build_platform_engine(resolved)
    session_factory = build_session_factory(engine)
    platform_factory = build_session_factory(platform_engine)
    checksums: dict[str, str] = {}
    try:
        async with platform_factory() as p_session:
            tenants = list(
                (
                    await p_session.execute(
                        select(Tenant)
                        .where(Tenant.status != "shredded")
                        .order_by(Tenant.slug.asc())
                    )
                )
                .scalars()
                .all()
            )

        for t in tenants:
            async with tenant_session_scope(session_factory, tenant_id=t.id) as t_session:
                await rate_pending_usage_events(t_session)

        if pool_micros > 0:
            async with platform_factory() as p_session:
                pool, shares = await allocate_shared_pool_platform(
                    p_session,
                    period=target_period,
                    pool_name=pool_name,
                    pool_micros=pool_micros,
                )
                await p_session.commit()
            if shares:
                await post_shared_allocations_to_ledgers(
                    session_factory,
                    pool_id=pool.id,
                    pool_name=pool.pool_name,
                    period=target_period,
                    shares=shares,
                )

        for t in tenants:
            async with tenant_session_scope(session_factory, tenant_id=t.id) as t_session:
                stmt = await run_monthly_close_for_tenant(
                    t_session,
                    tenant_slug=t.slug,
                    tenant_name=t.name,
                    period=target_period,
                )
                checksums[str(t.id)] = stmt.statement_sha256
        return checksums
    finally:
        await platform_engine.dispose()
        await engine.dispose()


def _run_monthly_close(
    *,
    period: str | None = None,
    pool_micros: int = 0,
    pool_name: str = "shared-infra",
) -> dict[str, str]:
    """Celery task executing shared pool allocation and idempotent monthly statement close."""
    return dict(
        _run_in_worker_loop(
            _run_monthly_close_async,
            period=period,
            pool_micros=pool_micros,
            pool_name=pool_name,
        )
    )


run_monthly_close_task: Any = celery_app.task(name="aegis.run_monthly_close")(_run_monthly_close)


async def _reconcile_provider_export_async(
    *,
    period: str | None = None,
    inject_variance_bps: int = 0,
    settings: Settings | None = None,
) -> int:
    resolved = settings or get_settings()
    configure_logging(level=resolved.log_level, service_name="aegis-worker")
    target_period = period or datetime.now(UTC).strftime("%Y-%m")
    platform_engine = build_platform_engine(resolved)
    platform_factory = build_session_factory(platform_engine)
    try:
        async with platform_factory() as p_session:
            export_rows = await generate_synthetic_mock_export(
                p_session,
                period=target_period,
                inject_variance_bps=inject_variance_bps,
            )
            results = await reconcile_provider_export(
                p_session,
                period=target_period,
                export_rows=export_rows,
            )
            await p_session.commit()
            return sum(1 for r in results if r.alert_triggered)
    finally:
        await platform_engine.dispose()


def _run_reconcile_provider_export(
    *,
    period: str | None = None,
    inject_variance_bps: int = 0,
) -> int:
    """Celery task reconciling ledger direct costs against provider export rows."""
    return int(
        _run_in_worker_loop(
            _reconcile_provider_export_async,
            period=period,
            inject_variance_bps=inject_variance_bps,
        )
    )


reconcile_provider_export_task: Any = celery_app.task(name="aegis.reconcile_provider_export")(
    _run_reconcile_provider_export
)


async def _anchor_audit_merkle_async(*, settings: Settings | None = None) -> str:
    resolved = settings or get_settings()
    configure_logging(level=resolved.log_level, service_name="aegis-worker")
    _ensure_worker_telemetry(resolved)
    engine = build_runtime_engine(resolved)
    platform_engine = build_platform_engine(resolved)
    app_sessions = build_session_factory(engine)
    platform_sessions = build_session_factory(platform_engine)
    worm_store = build_worm_store(resolved)
    try:
        res = await anchor_audit_merkle_platform(
            settings=resolved,
            app_sessions=app_sessions,
            platform_sessions=platform_sessions,
            worm_store=worm_store,
            metrics=get_default_metrics(),
        )
        return res.merkle_root
    finally:
        await platform_engine.dispose()
        await engine.dispose()


def _run_anchor_audit_merkle() -> str:
    """Celery periodic task anchoring cross-tenant audit Merkle roots into WORM storage."""
    return str(_run_in_worker_loop(_anchor_audit_merkle_async))


anchor_audit_merkle_task: Any = celery_app.task(name="aegis.anchor_audit_merkle")(
    _run_anchor_audit_merkle
)


async def _verify_audit_chains_async(*, settings: Settings | None = None) -> int:
    resolved = settings or get_settings()
    configure_logging(level=resolved.log_level, service_name="aegis-worker")
    _ensure_worker_telemetry(resolved)
    engine = build_runtime_engine(resolved)
    platform_engine = build_platform_engine(resolved)
    app_sessions = build_session_factory(engine)
    platform_sessions = build_session_factory(platform_engine)
    worm_store = build_worm_store(resolved)
    metrics = get_default_metrics()
    try:
        report = await verify_audit_platform(
            app_sessions=app_sessions,
            platform_sessions=platform_sessions,
            check_anchors=True,
            worm_store=worm_store,
            metrics=metrics,
        )
        if not report.valid:
            logger.error(
                "audit_chain_verification_failed",
                extra={
                    "broken_count": sum(1 for r in report.tenant_results if not r.valid),
                    "anchor_mismatches": len(report.anchor_mismatches),
                },
            )
            return sum(1 for r in report.tenant_results if not r.valid) + len(
                report.anchor_mismatches
            )
        return 0
    finally:
        await platform_engine.dispose()
        await engine.dispose()


def _run_verify_audit_chains() -> int:
    """Celery hourly task verifying all tenant hash chains and latest Merkle WORM anchor."""
    return int(_run_in_worker_loop(_verify_audit_chains_async))


verify_audit_chains_task: Any = celery_app.task(name="aegis.verify_audit_chains")(
    _run_verify_audit_chains
)
