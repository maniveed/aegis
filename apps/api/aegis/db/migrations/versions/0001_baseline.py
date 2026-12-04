"""Empty baseline migration establishing Alembic history.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-04 00:00:00+00:00
"""

from collections.abc import Sequence

revision: str = "0001_baseline"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Baseline revision intentionally performs no DDL."""


def downgrade() -> None:
    """Baseline downgrade intentionally performs no DDL."""
