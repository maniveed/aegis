"""Add W3C traceparent columns to app.usage_events and app.ingest_jobs for worker propagation.

Revision ID: 0008_telemetry_traceparent
Revises: 0007_cost_engine_and_budgets
Create Date: 2026-12-08 00:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_telemetry_traceparent"
down_revision: str | Sequence[str] | None = "0007_cost_engine_and_budgets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add nullable traceparent column on outbox usage_events and async ingest_jobs."""
    op.add_column(
        "usage_events",
        sa.Column("traceparent", sa.String(length=128), nullable=True),
        schema="app",
    )
    op.add_column(
        "ingest_jobs",
        sa.Column("traceparent", sa.String(length=128), nullable=True),
        schema="app",
    )


def downgrade() -> None:
    """Drop W3C traceparent columns cleanly."""
    op.drop_column("ingest_jobs", "traceparent", schema="app")
    op.drop_column("usage_events", "traceparent", schema="app")
