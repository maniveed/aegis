"""Administrative CLI for bootstrapping AEGIS platform operators and demo tenants."""

import argparse
import asyncio
from collections.abc import Sequence

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.api_keys import generate_api_key
from aegis.core.config import Settings, get_settings
from aegis.core.rbac import Role, permissions_for_role
from aegis.db.engine import build_async_engine, build_session_factory
from aegis.db.models import ApiKey, Tenant, User
from aegis.db.rls import TENANT_SETTING_KEY


async def bootstrap_platform_admin(
    *,
    session: AsyncSession,
    settings: Settings,
    idp_subject: str,
    email: str | None,
    issue_api_key: bool,
    seed_demo_tenants: bool,
) -> tuple[Tenant, User, str | None]:
    """Idempotently ensure the platform tenant and initial platform_admin user exist."""
    platform_tenant = (
        await session.execute(select(Tenant).where(Tenant.slug == "platform"))
    ).scalar_one_or_none()
    if platform_tenant is None:
        platform_tenant = Tenant(
            slug="platform",
            name="AEGIS Platform",
            status="active",
            plan="enterprise",
            region="ap-south-1",
        )
        session.add(platform_tenant)
        await session.flush()

    await session.execute(
        text(f"SELECT set_config('{TENANT_SETTING_KEY}', :tid, true)"),
        {"tid": str(platform_tenant.id)},
    )

    admin_user = (
        await session.execute(
            select(User).where(
                User.tenant_id == platform_tenant.id,
                User.idp_subject == idp_subject,
            )
        )
    ).scalar_one_or_none()
    if admin_user is None:
        admin_user = User(
            tenant_id=platform_tenant.id,
            idp_subject=idp_subject,
            email=email,
            display_name="Platform Admin",
            role=Role.PLATFORM_ADMIN.value,
            status="active",
        )
        session.add(admin_user)
        await session.flush()

    plaintext_key: str | None = None
    if issue_api_key:
        plaintext_key, prefix, secret_hash = generate_api_key(
            settings.api_key_pepper.get_secret_value()
        )
        session.add(
            ApiKey(
                tenant_id=platform_tenant.id,
                created_by_user_id=admin_user.id,
                name="bootstrap-platform-admin",
                prefix=prefix,
                secret_hash=secret_hash,
                role=Role.PLATFORM_ADMIN.value,
                scopes=sorted(perm.value for perm in permissions_for_role(Role.PLATFORM_ADMIN)),
            )
        )

    if seed_demo_tenants:
        for slug, name in (("orbit", "Orbit Health"), ("vertex", "Vertex Bank")):
            existing_demo = (
                await session.execute(select(Tenant).where(Tenant.slug == slug))
            ).scalar_one_or_none()
            if existing_demo is None:
                session.add(
                    Tenant(
                        slug=slug,
                        name=name,
                        status="active",
                        plan="enterprise",
                        region="ap-south-1",
                    )
                )

    await session.commit()
    return platform_tenant, admin_user, plaintext_key


async def _run_bootstrap(args: argparse.Namespace) -> None:
    settings = get_settings()
    engine = build_async_engine(settings)
    session_factory = build_session_factory(engine)
    try:
        async with session_factory() as session:
            tenant, user, plaintext = await bootstrap_platform_admin(
                session=session,
                settings=settings,
                idp_subject=args.subject,
                email=args.email,
                issue_api_key=args.issue_api_key,
                seed_demo_tenants=args.seed_demo_tenants,
            )
            print(f"Bootstrapped tenant={tenant.slug} ({tenant.id}) user={user.id}")
            if plaintext is not None:
                print(f"Bootstrap API key (shown once): {plaintext}")
    finally:
        await engine.dispose()


def build_parser() -> argparse.ArgumentParser:
    """Construct the AEGIS CLI argument parser."""
    parser = argparse.ArgumentParser(prog="aegis", description="AEGIS administration CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    boot = subparsers.add_parser(
        "bootstrap-platform-admin",
        help="Create the platform tenant and initial platform_admin user idempotently.",
    )
    boot.add_argument("--subject", required=True, help="IdP sub claim for the initial admin")
    boot.add_argument("--email", default="platform-admin@aegis.example", help="Admin email")
    boot.add_argument(
        "--issue-api-key",
        action="store_true",
        help="Mint and print a one-time bootstrap platform_admin API key",
    )
    boot.add_argument(
        "--seed-demo-tenants",
        action="store_true",
        help="Also ensure orbit and vertex demo tenants exist",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for the AEGIS CLI."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "bootstrap-platform-admin":
        asyncio.run(_run_bootstrap(args))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
