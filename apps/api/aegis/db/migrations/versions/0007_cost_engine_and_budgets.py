"""Create Phase 06 metering outbox, append-only ledger, budgets, statements, and price book.

Revision ID: 0007_cost_engine_and_budgets
Revises: 0006_guardrails_and_canaries
Create Date: 2026-12-08 00:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from aegis.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0007_cost_engine_and_budgets"
down_revision: str | Sequence[str] | None = "0006_guardrails_and_canaries"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES: tuple[str, ...] = (
    "usage_events",
    "cost_ledger",
    "tenant_budgets",
    "monthly_statements",
)

_PLATFORM_TABLES: tuple[str, ...] = (
    "price_book",
    "infra_cost_pools",
    "shared_cost_allocations",
    "cost_daily_aggregates",
    "cost_alerts",
)


def upgrade() -> None:
    """Create platform pricing/aggregates and RLS-forced tenant metering/cost tables."""
    # ------------------------------------------------------------------
    # 1. Platform pricing, cost pools, aggregates, and non-PII alerts
    # ------------------------------------------------------------------
    op.create_table(
        "price_book",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("feature", sa.String(length=16), nullable=False),
        sa.Column("in_micros_per_1m", sa.BigInteger(), nullable=False),
        sa.Column("out_micros_per_1m", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("cached_micros_per_1m", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("effective_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("effective_to", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        schema="platform",
    )
    op.create_index(
        "ix_platform_price_book_lookup",
        "price_book",
        ["provider", "model", "feature", "effective_from"],
        unique=False,
        schema="platform",
    )
    op.execute("ALTER TABLE platform.price_book OWNER TO aegis_migrator")

    op.create_table(
        "infra_cost_pools",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("period", sa.String(length=7), nullable=False),
        sa.Column("pool_name", sa.String(length=64), nullable=False),
        sa.Column("pool_micros", sa.BigInteger(), nullable=False),
        sa.Column("weight_requests", sa.Integer(), server_default="1", nullable=False),
        sa.Column("weight_cpu_ms", sa.Integer(), server_default="1", nullable=False),
        sa.Column("weight_stored_mib", sa.Integer(), server_default="1", nullable=False),
        sa.Column("weight_tokens", sa.Integer(), server_default="1", nullable=False),
        sa.Column("allocated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("period", "pool_name", name="uq_platform_infra_pool_period_name"),
        schema="platform",
    )
    op.create_index(
        "ix_platform_infra_cost_pools_period",
        "infra_cost_pools",
        ["period"],
        unique=False,
        schema="platform",
    )
    op.execute("ALTER TABLE platform.infra_cost_pools OWNER TO aegis_migrator")

    op.create_table(
        "shared_cost_allocations",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("pool_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("period", sa.String(length=7), nullable=False),
        sa.Column("weight_value", sa.BigInteger(), nullable=False),
        sa.Column("allocated_micros", sa.BigInteger(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["pool_id"],
            ["platform.infra_cost_pools.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("pool_id", "tenant_id", name="uq_platform_shared_alloc_pool_tenant"),
        schema="platform",
    )
    op.create_index(
        "ix_platform_shared_alloc_period_tenant",
        "shared_cost_allocations",
        ["period", "tenant_id"],
        unique=False,
        schema="platform",
    )
    op.execute("ALTER TABLE platform.shared_cost_allocations OWNER TO aegis_migrator")

    op.create_table(
        "cost_daily_aggregates",
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("day_utc", sa.Date(), nullable=False),
        sa.Column("feature", sa.String(length=16), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("requests_count", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("tokens_in", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("tokens_out", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("tokens_cached", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("cpu_ms", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("stored_bytes", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("direct_cost_micros", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("adjustment_micros", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("shared_cost_micros", sa.BigInteger(), server_default="0", nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("tenant_id", "day_utc", "feature", "provider", "model"),
        schema="platform",
    )
    op.create_index(
        "ix_platform_cost_daily_day_tenant",
        "cost_daily_aggregates",
        ["day_utc", "tenant_id"],
        unique=False,
        schema="platform",
    )
    op.execute("ALTER TABLE platform.cost_daily_aggregates OWNER TO aegis_migrator")

    op.create_table(
        "cost_alerts",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("alert_kind", sa.String(length=32), nullable=False),
        sa.Column("period", sa.String(length=7), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("metric_value", sa.BigInteger(), nullable=False),
        sa.Column("threshold_value", sa.BigInteger(), nullable=False),
        sa.Column(
            "details_json",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        schema="platform",
    )
    op.create_index(
        "ix_platform_cost_alerts_period_kind",
        "cost_alerts",
        ["period", "alert_kind"],
        unique=False,
        schema="platform",
    )
    op.create_index(
        "ix_platform_cost_alerts_tenant_created",
        "cost_alerts",
        ["tenant_id", "created_at"],
        unique=False,
        schema="platform",
    )
    op.execute("ALTER TABLE platform.cost_alerts OWNER TO aegis_migrator")

    # ------------------------------------------------------------------
    # 2. Tenant-isolated FORCE RLS tables in app.*
    # ------------------------------------------------------------------
    op.create_table(
        "usage_events",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("feature", sa.String(length=16), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("model_alias", sa.String(length=32), server_default="fast", nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("document_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("tokens_in", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("tokens_out", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("tokens_cached", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("requests_count", sa.BigInteger(), server_default="1", nullable=False),
        sa.Column("cpu_ms", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("stored_bytes", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("estimated", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["app.conversations.tenant_id", "app.conversations.id"],
            name="fk_usage_events_tenant_conversation",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["app.documents.tenant_id", "app.documents.id"],
            name="fk_usage_events_tenant_document",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_usage_events_tenant_id"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_usage_events_tenant_request_id"),
        schema="app",
    )
    op.create_index(
        "ix_usage_events_tenant_id",
        "usage_events",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_usage_events_tenant_occurred",
        "usage_events",
        ["tenant_id", "occurred_at"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.usage_events OWNER TO aegis_migrator")

    op.create_table(
        "cost_ledger",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("usage_event_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("adjusts_ledger_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("entry_kind", sa.String(length=24), nullable=False),
        sa.Column("feature", sa.String(length=16), nullable=False),
        sa.Column("period", sa.String(length=7), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("price_book_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("amount_micros", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=8), server_default="USD", nullable=False),
        sa.Column("reason", sa.String(length=128), nullable=True),
        sa.Column(
            "posted_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "usage_event_id"],
            ["app.usage_events.tenant_id", "app.usage_events.id"],
            name="fk_cost_ledger_tenant_usage_event",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "adjusts_ledger_id"],
            ["app.cost_ledger.tenant_id", "app.cost_ledger.id"],
            name="fk_cost_ledger_adjusts_self",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["price_book_id"],
            ["platform.price_book.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_cost_ledger_tenant_id"),
        schema="app",
    )
    op.create_index(
        "ix_cost_ledger_tenant_id",
        "cost_ledger",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_cost_ledger_tenant_period",
        "cost_ledger",
        ["tenant_id", "period"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_cost_ledger_tenant_posted",
        "cost_ledger",
        ["tenant_id", "posted_at"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "uq_cost_ledger_charge_event",
        "cost_ledger",
        ["tenant_id", "usage_event_id"],
        unique=True,
        schema="app",
        postgresql_where=sa.text("usage_event_id IS NOT NULL AND entry_kind = 'charge'"),
    )
    op.create_index(
        "uq_cost_ledger_shared_pool_period",
        "cost_ledger",
        ["tenant_id", "period", "reason"],
        unique=True,
        schema="app",
        postgresql_where=sa.text("entry_kind = 'shared_allocation' AND reason IS NOT NULL"),
    )
    op.execute("ALTER TABLE app.cost_ledger OWNER TO aegis_migrator")

    op.create_table(
        "tenant_budgets",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("monthly_limit_micros", sa.BigInteger(), nullable=False),
        sa.Column("alert_threshold_pct", sa.Integer(), server_default="80", nullable=False),
        sa.Column("exceed_action", sa.String(length=16), server_default="block", nullable=False),
        sa.Column(
            "degrade_model_alias",
            sa.String(length=32),
            server_default="fast",
            nullable=False,
        ),
        sa.Column("last_alert_period", sa.String(length=7), nullable=True),
        sa.Column("last_exceeded_period", sa.String(length=7), nullable=True),
        sa.Column("updated_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "updated_by_user_id"],
            ["app.users.tenant_id", "app.users.id"],
            name="fk_tenant_budgets_tenant_user",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_budgets_tenant"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_tenant_budgets_tenant_id"),
        schema="app",
    )
    op.create_index(
        "ix_tenant_budgets_tenant_id",
        "tenant_budgets",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.tenant_budgets OWNER TO aegis_migrator")

    op.create_table(
        "monthly_statements",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("period", sa.String(length=7), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="closed", nullable=False),
        sa.Column("direct_cost_micros", sa.BigInteger(), nullable=False),
        sa.Column("shared_cost_micros", sa.BigInteger(), nullable=False),
        sa.Column("adjustments_micros", sa.BigInteger(), nullable=False),
        sa.Column("total_cost_micros", sa.BigInteger(), nullable=False),
        sa.Column("total_requests", sa.BigInteger(), nullable=False),
        sa.Column("total_tokens", sa.BigInteger(), nullable=False),
        sa.Column(
            "statement_json",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            nullable=False,
        ),
        sa.Column("statement_sha256", sa.String(length=64), nullable=False),
        sa.Column("pdf_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("pdf_sha256", sa.String(length=64), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["platform.tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_monthly_statements_tenant_id"),
        sa.UniqueConstraint("tenant_id", "period", name="uq_monthly_statements_tenant_period"),
        schema="app",
    )
    op.create_index(
        "ix_monthly_statements_tenant_id",
        "monthly_statements",
        ["tenant_id"],
        unique=False,
        schema="app",
    )
    op.create_index(
        "ix_monthly_statements_tenant_period",
        "monthly_statements",
        ["tenant_id", "period"],
        unique=False,
        schema="app",
    )
    op.execute("ALTER TABLE app.monthly_statements OWNER TO aegis_migrator")

    for table_name in NEW_TENANT_TABLES:
        enable_tenant_rls(table_name, schema="app")

    # Enforce INSERT-only / append-only invariants on metering, ledger, and closed statements.
    op.execute(
        "REVOKE UPDATE, DELETE ON TABLE "
        "app.usage_events, app.cost_ledger, app.monthly_statements "
        "FROM PUBLIC, aegis_app"
    )

    # ------------------------------------------------------------------
    # 3. Role privileges, read-only view, SECURITY DEFINER lookups & sync triggers
    # ------------------------------------------------------------------
    for tbl in _PLATFORM_TABLES:
        op.execute(f"REVOKE ALL ON TABLE platform.{tbl} FROM PUBLIC, aegis_app")
        op.execute(
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE platform.{tbl} TO aegis_platform"
        )

    op.execute(
        """
        CREATE OR REPLACE VIEW platform.v_tenant_monthly_costs AS
        SELECT
            a.tenant_id,
            t.slug AS tenant_slug,
            t.name AS tenant_name,
            to_char(a.day_utc, 'YYYY-MM') AS period,
            COALESCE(SUM(a.requests_count), 0)::bigint AS requests_count,
            COALESCE(SUM(a.tokens_in), 0)::bigint AS tokens_in,
            COALESCE(SUM(a.tokens_out), 0)::bigint AS tokens_out,
            COALESCE(SUM(a.tokens_cached), 0)::bigint AS tokens_cached,
            COALESCE(SUM(a.cpu_ms), 0)::bigint AS cpu_ms,
            COALESCE(SUM(a.stored_bytes), 0)::bigint AS stored_bytes,
            COALESCE(SUM(a.direct_cost_micros), 0)::bigint AS direct_cost_micros,
            COALESCE(SUM(a.adjustment_micros), 0)::bigint AS adjustment_micros,
            COALESCE(SUM(a.shared_cost_micros), 0)::bigint AS shared_cost_micros,
            COALESCE(
                SUM(a.direct_cost_micros + a.adjustment_micros + a.shared_cost_micros),
                0
            )::bigint AS total_cost_micros
        FROM platform.cost_daily_aggregates AS a
        JOIN platform.tenants AS t ON t.id = a.tenant_id
        GROUP BY a.tenant_id, t.slug, t.name, to_char(a.day_utc, 'YYYY-MM');
        """
    )
    op.execute("ALTER VIEW platform.v_tenant_monthly_costs OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON TABLE platform.v_tenant_monthly_costs FROM PUBLIC, aegis_app")
    op.execute("GRANT SELECT ON TABLE platform.v_tenant_monthly_costs TO aegis_platform")

    # Lookup effective-dated price book row without granting platform table SELECT to aegis_app.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_lookup_price_book(
            p_provider text,
            p_model text,
            p_feature text,
            p_at timestamptz
        )
        RETURNS TABLE(
            price_book_id uuid,
            in_micros_per_1m bigint,
            out_micros_per_1m bigint,
            cached_micros_per_1m bigint
        )
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
            SELECT
                pb.id AS price_book_id,
                pb.in_micros_per_1m,
                pb.out_micros_per_1m,
                pb.cached_micros_per_1m
            FROM platform.price_book AS pb
            WHERE pb.feature = p_feature
              AND pb.provider IN (p_provider, '*')
              AND pb.model IN (p_model, '*')
              AND pb.effective_from <= p_at
              AND (pb.effective_to IS NULL OR p_at < pb.effective_to)
            ORDER BY
                (CASE WHEN pb.provider = p_provider THEN 1 ELSE 0 END) DESC,
                (CASE WHEN pb.model = p_model THEN 1 ELSE 0 END) DESC,
                pb.effective_from DESC
            LIMIT 1;
        $$;
        """
    )
    op.execute(
        "ALTER FUNCTION platform.fn_lookup_price_book(text, text, text, timestamptz) "
        "OWNER TO aegis_migrator"
    )
    op.execute(
        "REVOKE ALL ON FUNCTION platform.fn_lookup_price_book(text, text, text, timestamptz) "
        "FROM PUBLIC"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION platform.fn_lookup_price_book(text, text, text, timestamptz) "
        "TO aegis_app, aegis_platform"
    )

    # Record non-PII budget alert for the verified current tenant context only.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_record_cost_alert(
            p_id uuid,
            p_tenant_id uuid,
            p_alert_kind text,
            p_period text,
            p_severity text,
            p_metric_value bigint,
            p_threshold_value bigint
        )
        RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
        DECLARE
            v_ctx text := NULLIF(current_setting('app.tenant_id', true), '');
        BEGIN
            IF v_ctx IS NULL OR v_ctx::uuid <> p_tenant_id THEN
                RAISE EXCEPTION 'Tenant context mismatch recording cost alert';
            END IF;
            INSERT INTO platform.cost_alerts (
                id,
                tenant_id,
                alert_kind,
                period,
                severity,
                metric_value,
                threshold_value,
                details_json
            )
            VALUES (
                p_id,
                p_tenant_id,
                p_alert_kind,
                p_period,
                p_severity,
                p_metric_value,
                p_threshold_value,
                '{}'::jsonb
            );
        END;
        $$;
        """
    )
    op.execute(
        "ALTER FUNCTION platform.fn_record_cost_alert("
        "uuid, uuid, text, text, text, bigint, bigint) OWNER TO aegis_migrator"
    )
    op.execute(
        "REVOKE ALL ON FUNCTION platform.fn_record_cost_alert("
        "uuid, uuid, text, text, text, bigint, bigint) FROM PUBLIC"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION platform.fn_record_cost_alert("
        "uuid, uuid, text, text, text, bigint, bigint) TO aegis_app"
    )

    # Trigger keeping platform.cost_daily_aggregates synced from app.usage_events (content-free).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_sync_usage_event_aggregate()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
        DECLARE
            v_day date := (NEW.occurred_at AT TIME ZONE 'UTC')::date;
        BEGIN
            INSERT INTO platform.cost_daily_aggregates (
                tenant_id,
                day_utc,
                feature,
                provider,
                model,
                requests_count,
                tokens_in,
                tokens_out,
                tokens_cached,
                cpu_ms,
                stored_bytes
            )
            VALUES (
                NEW.tenant_id,
                v_day,
                NEW.feature,
                NEW.provider,
                NEW.model,
                NEW.requests_count,
                NEW.tokens_in,
                NEW.tokens_out,
                NEW.tokens_cached,
                NEW.cpu_ms,
                NEW.stored_bytes
            )
            ON CONFLICT (tenant_id, day_utc, feature, provider, model)
            DO UPDATE SET
                requests_count =
                    platform.cost_daily_aggregates.requests_count + EXCLUDED.requests_count,
                tokens_in =
                    platform.cost_daily_aggregates.tokens_in + EXCLUDED.tokens_in,
                tokens_out =
                    platform.cost_daily_aggregates.tokens_out + EXCLUDED.tokens_out,
                tokens_cached =
                    platform.cost_daily_aggregates.tokens_cached + EXCLUDED.tokens_cached,
                cpu_ms =
                    platform.cost_daily_aggregates.cpu_ms + EXCLUDED.cpu_ms,
                stored_bytes =
                    platform.cost_daily_aggregates.stored_bytes + EXCLUDED.stored_bytes;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute("ALTER FUNCTION platform.fn_sync_usage_event_aggregate() OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON FUNCTION platform.fn_sync_usage_event_aggregate() FROM PUBLIC")
    op.execute(
        """
        CREATE TRIGGER tr_sync_usage_event_aggregate
        AFTER INSERT ON app.usage_events
        FOR EACH ROW EXECUTE FUNCTION platform.fn_sync_usage_event_aggregate()
        """
    )

    # Trigger syncing platform.cost_daily_aggregates from app.cost_ledger (integer micros).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.fn_sync_cost_ledger_aggregate()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = platform, pg_catalog
        AS $$
        DECLARE
            v_day date := (NEW.posted_at AT TIME ZONE 'UTC')::date;
            v_direct bigint :=
                CASE WHEN NEW.entry_kind = 'charge' THEN NEW.amount_micros ELSE 0 END;
            v_adj bigint :=
                CASE WHEN NEW.entry_kind = 'adjustment' THEN NEW.amount_micros ELSE 0 END;
            v_shared bigint :=
                CASE WHEN NEW.entry_kind = 'shared_allocation' THEN NEW.amount_micros ELSE 0 END;
        BEGIN
            INSERT INTO platform.cost_daily_aggregates (
                tenant_id,
                day_utc,
                feature,
                provider,
                model,
                direct_cost_micros,
                adjustment_micros,
                shared_cost_micros
            )
            VALUES (
                NEW.tenant_id,
                v_day,
                NEW.feature,
                NEW.provider,
                NEW.model,
                v_direct,
                v_adj,
                v_shared
            )
            ON CONFLICT (tenant_id, day_utc, feature, provider, model)
            DO UPDATE SET
                direct_cost_micros =
                    platform.cost_daily_aggregates.direct_cost_micros + EXCLUDED.direct_cost_micros,
                adjustment_micros =
                    platform.cost_daily_aggregates.adjustment_micros + EXCLUDED.adjustment_micros,
                shared_cost_micros =
                    platform.cost_daily_aggregates.shared_cost_micros + EXCLUDED.shared_cost_micros;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute("ALTER FUNCTION platform.fn_sync_cost_ledger_aggregate() OWNER TO aegis_migrator")
    op.execute("REVOKE ALL ON FUNCTION platform.fn_sync_cost_ledger_aggregate() FROM PUBLIC")
    op.execute(
        """
        CREATE TRIGGER tr_sync_cost_ledger_aggregate
        AFTER INSERT ON app.cost_ledger
        FOR EACH ROW EXECUTE FUNCTION platform.fn_sync_cost_ledger_aggregate()
        """
    )

    # ------------------------------------------------------------------
    # 4. Seed baseline effective-dated micro-USD price book rows
    # ------------------------------------------------------------------
    op.execute(
        """
        INSERT INTO platform.price_book (
            id, provider, model, feature,
            in_micros_per_1m, out_micros_per_1m, cached_micros_per_1m,
            effective_from
        ) VALUES
        ('10000000-0000-0000-0000-000000000001', 'mock', 'mock-fast', 'chat',
         150000, 600000, 75000, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000002', 'mock', 'mock-balanced', 'chat',
         1000000, 3000000, 250000, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000003', 'mock', 'mock-reasoning', 'chat',
         3000000, 12000000, 750000, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000004', 'mock', 'mock-local', 'chat',
         100000, 300000, 25000, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000005', 'mock', 'mock-mock', 'chat',
         50000, 100000, 10000, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000006', 'mock', '*', 'embed',
         100000, 0, 0, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000007', 'mock', '*', 'ingest',
         200000, 0, 0, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000008', 'gemini', '*', 'chat',
         300000, 2500000, 75000, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000009', 'gemini', '*', 'embed',
         150000, 0, 0, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000010', 'openai', '*', 'chat',
         2500000, 10000000, 625000, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000011', 'openai', '*', 'embed',
         130000, 0, 0, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000012', 'ollama', '*', 'chat',
         80000, 200000, 0, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000013', 'ollama', '*', 'embed',
         40000, 0, 0, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000014', 'internal', '*', 'ingest',
         200000, 0, 0, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000015', '*', '*', 'chat',
         500000, 1500000, 100000, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000016', '*', '*', 'embed',
         100000, 0, 0, '2025-01-01T00:00:00Z'),
        ('10000000-0000-0000-0000-000000000017', '*', '*', 'ingest',
         200000, 0, 0, '2025-01-01T00:00:00Z')
        ON CONFLICT (id) DO NOTHING
        """
    )


def downgrade() -> None:
    """Drop Phase 06 triggers, functions, view, tenant tables, and platform tables."""
    op.execute("DROP TRIGGER IF EXISTS tr_sync_cost_ledger_aggregate ON app.cost_ledger")
    op.execute("DROP FUNCTION IF EXISTS platform.fn_sync_cost_ledger_aggregate()")
    op.execute("DROP TRIGGER IF EXISTS tr_sync_usage_event_aggregate ON app.usage_events")
    op.execute("DROP FUNCTION IF EXISTS platform.fn_sync_usage_event_aggregate()")
    op.execute(
        "DROP FUNCTION IF EXISTS platform.fn_record_cost_alert("
        "uuid, uuid, text, text, text, bigint, bigint)"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS platform.fn_lookup_price_book(text, text, text, timestamptz)"
    )
    op.execute("DROP VIEW IF EXISTS platform.v_tenant_monthly_costs")

    for table_name in reversed(NEW_TENANT_TABLES):
        disable_tenant_rls(table_name, schema="app")

    op.drop_index(
        "ix_monthly_statements_tenant_period",
        table_name="monthly_statements",
        schema="app",
    )
    op.drop_index(
        "ix_monthly_statements_tenant_id",
        table_name="monthly_statements",
        schema="app",
    )
    op.drop_table("monthly_statements", schema="app")

    op.drop_index("ix_tenant_budgets_tenant_id", table_name="tenant_budgets", schema="app")
    op.drop_table("tenant_budgets", schema="app")

    op.drop_index(
        "uq_cost_ledger_shared_pool_period",
        table_name="cost_ledger",
        schema="app",
        postgresql_where=sa.text("entry_kind = 'shared_allocation' AND reason IS NOT NULL"),
    )
    op.drop_index(
        "uq_cost_ledger_charge_event",
        table_name="cost_ledger",
        schema="app",
        postgresql_where=sa.text("usage_event_id IS NOT NULL AND entry_kind = 'charge'"),
    )
    op.drop_index("ix_cost_ledger_tenant_posted", table_name="cost_ledger", schema="app")
    op.drop_index("ix_cost_ledger_tenant_period", table_name="cost_ledger", schema="app")
    op.drop_index("ix_cost_ledger_tenant_id", table_name="cost_ledger", schema="app")
    op.drop_table("cost_ledger", schema="app")

    op.drop_index("ix_usage_events_tenant_occurred", table_name="usage_events", schema="app")
    op.drop_index("ix_usage_events_tenant_id", table_name="usage_events", schema="app")
    op.drop_table("usage_events", schema="app")

    op.drop_index(
        "ix_platform_cost_alerts_tenant_created",
        table_name="cost_alerts",
        schema="platform",
    )
    op.drop_index(
        "ix_platform_cost_alerts_period_kind",
        table_name="cost_alerts",
        schema="platform",
    )
    op.drop_table("cost_alerts", schema="platform")

    op.drop_index(
        "ix_platform_cost_daily_day_tenant",
        table_name="cost_daily_aggregates",
        schema="platform",
    )
    op.drop_table("cost_daily_aggregates", schema="platform")

    op.drop_index(
        "ix_platform_shared_alloc_period_tenant",
        table_name="shared_cost_allocations",
        schema="platform",
    )
    op.drop_table("shared_cost_allocations", schema="platform")

    op.drop_index(
        "ix_platform_infra_cost_pools_period",
        table_name="infra_cost_pools",
        schema="platform",
    )
    op.drop_table("infra_cost_pools", schema="platform")

    op.drop_index(
        "ix_platform_price_book_lookup",
        table_name="price_book",
        schema="platform",
    )
    op.drop_table("price_book", schema="platform")
