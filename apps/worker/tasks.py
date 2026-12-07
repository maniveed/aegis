"""Tenant-scoped background tasks executed by the Celery worker under FORCE RLS."""

import asyncio
import concurrent.futures
import logging
from typing import Any
from uuid import UUID

from sqlalchemy import select

from aegis.core.config import Settings, get_settings
from aegis.core.crypto import build_key_provider
from aegis.core.logging import configure_logging
from aegis.core.tenancy import tenant_session_scope
from aegis.db.engine import build_platform_engine, build_runtime_engine, build_session_factory
from aegis.db.models import Tenant
from aegis.db.repositories import PiiVaultRepository
from aegis.guard.service import build_guardrail_engine
from aegis.llm.router import build_llm_router
from aegis.privacy.service import PiiEngine
from aegis.rag.ingest import process_document_ingestion
from worker.celery_app import celery_app

logger = logging.getLogger("aegis.worker.tasks")


async def _ingest_document_async(
    *,
    tenant_id: str,
    document_id: str,
    job_id: str,
) -> int:
    settings = get_settings()
    configure_logging(level=settings.log_level, service_name="aegis-worker")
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
