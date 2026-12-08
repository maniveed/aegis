"""Celery application configured strictly from AEGIS Settings."""

from celery import Celery

from aegis.core.config import Settings, get_settings


def build_celery_app(settings: Settings | None = None) -> Celery:
    """Create the configured Celery instance bound to AEGIS Redis broker."""
    resolved = settings or get_settings()
    app = Celery(
        "aegis",
        broker=resolved.redis_url,
        backend=resolved.redis_url,
        include=["worker.tasks"],
    )
    app.conf.update(
        task_serializer="json",
        accept_content=["json"],
        result_serializer="json",
        timezone="UTC",
        enable_utc=True,
        task_always_eager=resolved.celery_task_always_eager,
        task_eager_propagates=True,
        worker_hijack_root_logger=False,
        broker_connection_retry_on_startup=True,
        beat_schedule={
            "purge-expired-pii-vault-hourly": {
                "task": "aegis.purge_expired_pii_vault",
                "schedule": 3600.0,
            },
            "rate-usage-events-every-minute": {
                "task": "aegis.rate_usage_events",
                "schedule": 60.0,
            },
            "check-spend-anomalies-hourly": {
                "task": "aegis.check_spend_anomalies",
                "schedule": 3600.0,
            },
            "anchor-audit-merkle-5m": {
                "task": "aegis.anchor_audit_merkle",
                "schedule": 300.0,
            },
            "verify-audit-chains-hourly": {
                "task": "aegis.verify_audit_chains",
                "schedule": 3600.0,
            },
        },
    )
    return app


celery_app: Celery = build_celery_app()
