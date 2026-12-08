"""90-day multi-tenant usage seeder populating cost aggregates, pools, closes, and finance key."""

import argparse
import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from aegis.core.api_keys import generate_api_key
from aegis.core.config import Settings, get_settings
from aegis.core.rbac import Role, permissions_for_role
from aegis.core.tenancy import tenant_session_scope
from aegis.cost.allocator import allocate_shared_pool_platform, post_shared_allocations_to_ledgers
from aegis.cost.rating import rate_pending_usage_events, record_usage_event
from aegis.cost.statements import run_monthly_close_for_tenant
from aegis.db.engine import build_platform_engine, build_runtime_engine, build_session_factory
from aegis.db.models import ApiKey, Tenant, User
from aegis.db.rls import TENANT_SETTING_KEY

_SEED_DAYS = 90


@dataclass(frozen=True, slots=True)
class SeededUsageSummary:
    """Summary metrics returned after deterministic 90-day multi-tenant usage seeding."""

    days_seeded: int
    events_created: int
    events_rated: int
    closed_periods: tuple[str, ...]
    finance_viewer_api_key: str | None


async def provision_finance_viewer_key(
    *,
    app_engine: AsyncEngine,
    platform_engine: AsyncEngine,
    settings: Settings,
) -> str:
    """Ensure a platform-scoped finance_viewer user and API key exist inside platform tenant."""
    app_sessions = build_session_factory(app_engine)
    platform_sessions = build_session_factory(platform_engine)
    async with platform_sessions() as p_session:
        platform_tenant = (
            await p_session.execute(select(Tenant).where(Tenant.slug == "platform"))
        ).scalar_one()

    async with app_sessions() as session:
        async with session.begin():
            await session.execute(
                text(f"SELECT set_config('{TENANT_SETTING_KEY}', :tid, true)"),
                {"tid": str(platform_tenant.id)},
            )
            viewer = (
                await session.execute(
                    select(User).where(
                        User.tenant_id == platform_tenant.id,
                        User.idp_subject == "seed-finance-viewer",
                    )
                )
            ).scalar_one_or_none()
            if viewer is None:
                viewer = User(
                    tenant_id=platform_tenant.id,
                    idp_subject="seed-finance-viewer",
                    email="finance@aegis.example",
                    display_name="Finance Viewer",
                    role=Role.FINANCE_VIEWER.value,
                    status="active",
                )
                session.add(viewer)
                await session.flush()

            plain_key, prefix, secret_hash = generate_api_key(
                settings.api_key_pepper.get_secret_value()
            )
            session.add(
                ApiKey(
                    tenant_id=platform_tenant.id,
                    created_by_user_id=viewer.id,
                    name="seed-finance-viewer-key",
                    prefix=prefix,
                    secret_hash=secret_hash,
                    role=Role.FINANCE_VIEWER.value,
                    scopes=sorted(perm.value for perm in permissions_for_role(Role.FINANCE_VIEWER)),
                )
            )
        return plain_key


async def seed_90_day_usage_history(
    *,
    app_engine: AsyncEngine,
    platform_engine: AsyncEngine,
    settings: Settings,
    days: int = _SEED_DAYS,
    reference_now: datetime | None = None,
    shared_pool_micros: int = 1_000_000,
    issue_finance_key: bool = True,
) -> SeededUsageSummary:
    """Idempotently populate 90 days of chat/embed/ingest usage and completed monthly closes."""
    app_sessions = build_session_factory(app_engine)
    platform_sessions = build_session_factory(platform_engine)
    now = (reference_now or datetime.now(UTC)).replace(hour=12, minute=0, second=0, microsecond=0)

    async with platform_sessions() as p_session:
        tenants = list(
            (
                await p_session.execute(
                    select(Tenant)
                    .where(Tenant.slug != "platform", Tenant.status != "shredded")
                    .order_by(Tenant.slug.asc())
                )
            )
            .scalars()
            .all()
        )

    events_created = 0
    events_rated = 0
    periods_seen: set[str] = set()

    for idx_tenant, tenant in enumerate(tenants):
        scale = 3 if idx_tenant % 2 == 0 else 2
        async with tenant_session_scope(app_sessions, tenant_id=tenant.id) as session:
            for offset in range(days - 1, -1, -1):
                day_ts = now - timedelta(days=offset)
                periods_seen.add(day_ts.strftime("%Y-%m"))
                chat_tokens_in = (1_200 + (offset * 37) % 900) * scale
                chat_tokens_out = (450 + (offset * 19) % 400) * scale
                specs = (
                    ("chat", "mock", "mock-fast", "fast", chat_tokens_in, chat_tokens_out, 18, 0),
                    ("embed", "mock", "mock-embed", "embed", 600 * scale, 0, 5, 0),
                    (
                        "ingest",
                        "internal",
                        "ingest-pipeline",
                        "internal",
                        800 * scale,
                        0,
                        42,
                        65_536 * scale,
                    ),
                )
                for feat, prov, model, alias, t_in, t_out, cpu, stored in specs:
                    req_id = f"seed90:{tenant.slug}:{day_ts.strftime('%Y%m%d')}:{feat}"
                    inserted = await record_usage_event(
                        session,
                        request_id=req_id,
                        feature=feat,
                        provider=prov,
                        model=model,
                        model_alias=alias,
                        tokens_in=t_in,
                        tokens_out=t_out,
                        tokens_cached=0,
                        requests_count=scale,
                        cpu_ms=cpu * scale,
                        stored_bytes=stored,
                        estimated=False,
                        occurred_at=day_ts,
                    )
                    if inserted is not None:
                        events_created += 1

            events_rated += await rate_pending_usage_events(session, batch_size=2_000)

    current_period = now.strftime("%Y-%m")
    completed_periods = sorted(p for p in periods_seen if p < current_period)
    for period in completed_periods:
        async with platform_sessions() as p_session:
            pool, shares = await allocate_shared_pool_platform(
                p_session,
                period=period,
                pool_name="shared-infra",
                pool_micros=shared_pool_micros,
            )
            await p_session.commit()
        if shares:
            await post_shared_allocations_to_ledgers(
                app_sessions,
                pool_id=pool.id,
                pool_name=pool.pool_name,
                period=period,
                shares=shares,
            )
        for tenant in tenants:
            async with tenant_session_scope(app_sessions, tenant_id=tenant.id) as t_session:
                await run_monthly_close_for_tenant(
                    t_session,
                    tenant_slug=tenant.slug,
                    tenant_name=tenant.name,
                    period=period,
                )

    finance_key: str | None = None
    if issue_finance_key:
        finance_key = await provision_finance_viewer_key(
            app_engine=app_engine,
            platform_engine=platform_engine,
            settings=settings,
        )

    return SeededUsageSummary(
        days_seeded=days,
        events_created=events_created,
        events_rated=events_rated,
        closed_periods=tuple(completed_periods),
        finance_viewer_api_key=finance_key,
    )


async def _run_cli(*, days: int, pool_micros: int) -> None:
    settings = get_settings()
    app_engine = build_runtime_engine(settings)
    platform_engine = build_platform_engine(settings)
    try:
        summary = await seed_90_day_usage_history(
            app_engine=app_engine,
            platform_engine=platform_engine,
            settings=settings,
            days=days,
            shared_pool_micros=pool_micros,
        )
        print(
            f"Seeded {summary.days_seeded} days: events_created={summary.events_created}, "
            f"events_rated={summary.events_rated}, closed_periods={list(summary.closed_periods)}"
        )
    finally:
        await platform_engine.dispose()
        await app_engine.dispose()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint seeding 90 days of multi-tenant usage, costs, and closed statements."""
    parser = argparse.ArgumentParser(description="Seed 90-day multi-tenant usage & cost history.")
    parser.add_argument("--days", type=int, default=_SEED_DAYS, help="Number of historical days")
    parser.add_argument(
        "--pool-micros",
        type=int,
        default=1_000_000,
        help="Shared infra pool per closed month in micro-USD",
    )
    args = parser.parse_args(argv)
    asyncio.run(_run_cli(days=args.days, pool_micros=args.pool_micros))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
