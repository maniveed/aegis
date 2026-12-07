"""Celery worker process entrypoint sharing centralized AEGIS Settings."""

import logging

from aegis.core.config import get_settings
from aegis.core.logging import configure_logging
from worker.celery_app import celery_app

logger = logging.getLogger("aegis.worker")


def main() -> None:
    """Start the AEGIS Celery worker runtime with non-privileged DB configuration."""
    settings = get_settings()
    configure_logging(level=settings.log_level, service_name="aegis-worker")
    logger.info("worker_startup_complete")
    celery_app.worker_main(
        argv=[
            "worker",
            "--loglevel=INFO",
            "--concurrency=2",
            "--without-gossip",
            "--without-mingle",
        ]
    )


if __name__ == "__main__":
    main()
