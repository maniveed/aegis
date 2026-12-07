"""Tenant-scoped background tasks executed by the Celery worker under FORCE RLS."""

import asyncio
import concurrent.futures
import logging
from typing import Any
from uuid import UUID

from aegis.core.config import get_settings
from aegis.core.crypto import build_key_provider
from aegis.core.logging import configure_logging
from aegis.db.engine import build_runtime_engine, build_session_factory
from aegis.llm.router import build_llm_router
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
    try:
        chunk_count = await process_document_ingestion(
            session_factory=session_factory,
            key_provider=key_provider,
            router=router,
            settings=settings,
            tenant_id=UUID(tenant_id),
            document_id=UUID(document_id),
            job_id=UUID(job_id),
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
