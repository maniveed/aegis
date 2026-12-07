"""Idempotent collision-heavy tenant seeder for Orbit Health and Vertex Bank."""

import argparse
import asyncio
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from aegis.cli import bootstrap_platform_admin
from aegis.core.api_keys import generate_api_key
from aegis.core.config import Settings, get_settings
from aegis.core.crypto import KeyProvider, build_key_provider
from aegis.core.rbac import Role, permissions_for_role
from aegis.core.tenancy import tenant_session_scope
from aegis.db.engine import build_async_engine, build_runtime_engine, build_session_factory
from aegis.db.models import Document, Tenant, User
from aegis.db.repositories import (
    ApiKeyRepository,
    CanaryRepository,
    ConversationRepository,
    DocumentRepository,
)

COLLIDING_EMAIL = "alice@shared.example"
COLLIDING_SUBJECT = "shared-analyst-sub"
COLLIDING_DOC_TITLE = "Q3 Strategic Risk Memo"
COLLIDING_CONVERSATION_TITLE = "Board Q3 Briefing"


@dataclass(frozen=True, slots=True)
class SeededTenantData:
    """Identifiers and non-persisted test credentials for one seeded tenant."""

    tenant_id: UUID
    slug: str
    name: str
    admin_user_id: UUID
    analyst_user_id: UUID
    admin_api_key_id: UUID
    admin_api_key: str
    analyst_api_key_id: UUID
    analyst_api_key: str
    doc_id: UUID
    doc_plaintext: str
    chunk_ids: tuple[UUID, ...]
    conversation_id: UUID


@dataclass(frozen=True, slots=True)
class SeededEnvironment:
    """Combined bootstrap + Orbit Health + Vertex Bank fixture handle."""

    platform_tenant_id: UUID
    platform_admin_api_key: str
    orbit: SeededTenantData
    vertex: SeededTenantData


async def _upsert_tenant(
    session: AsyncSession,
    *,
    slug: str,
    name: str,
) -> Tenant:
    existing = (
        await session.execute(select(Tenant).where(Tenant.slug == slug))
    ).scalar_one_or_none()
    if existing is None:
        existing = Tenant(
            slug=slug,
            name=name,
            status="active",
            plan="enterprise",
            region="ap-south-1",
        )
        session.add(existing)
        await session.flush()
    return existing


async def _upsert_user(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    idp_subject: str,
    email: str,
    display_name: str,
    role: Role,
) -> User:
    stmt = (
        pg_insert(User)
        .values(
            tenant_id=tenant_id,
            idp_subject=idp_subject,
            email=email,
            display_name=display_name,
            role=role.value,
            status="active",
        )
        .on_conflict_do_nothing(index_elements=["tenant_id", "idp_subject"])
    )
    await session.execute(stmt)
    await session.flush()
    user = (
        await session.execute(
            select(User).where(User.tenant_id == tenant_id, User.idp_subject == idp_subject)
        )
    ).scalar_one()
    return user


async def _seed_single_tenant(
    *,
    app_sessions: async_sessionmaker[AsyncSession],
    key_provider: KeyProvider,
    settings: Settings,
    tenant: Tenant,
    confidential_marker: str,
) -> SeededTenantData:
    pepper = settings.api_key_pepper.get_secret_value()
    async with tenant_session_scope(app_sessions, tenant_id=tenant.id) as session:
        admin_user = await _upsert_user(
            session,
            tenant_id=tenant.id,
            idp_subject=f"{tenant.slug}-seed-admin",
            email=f"admin@{tenant.slug}.example",
            display_name=f"{tenant.name} Admin",
            role=Role.TENANT_ADMIN,
        )
        # Intentional cross-tenant collision on both email and idp_subject.
        analyst_user = await _upsert_user(
            session,
            tenant_id=tenant.id,
            idp_subject=COLLIDING_SUBJECT,
            email=COLLIDING_EMAIL,
            display_name="Alice Shared",
            role=Role.ANALYST,
        )

        admin_plain, admin_prefix, admin_hash = generate_api_key(pepper)
        admin_key = await ApiKeyRepository.create_key(
            session,
            created_by_user_id=admin_user.id,
            name=f"{tenant.slug}-seed-admin-key",
            prefix=admin_prefix,
            secret_hash=admin_hash,
            role=Role.TENANT_ADMIN.value,
            scopes=sorted(perm.value for perm in permissions_for_role(Role.TENANT_ADMIN)),
            expires_at=None,
        )

        analyst_plain, analyst_prefix, analyst_hash = generate_api_key(pepper)
        analyst_key = await ApiKeyRepository.create_key(
            session,
            created_by_user_id=analyst_user.id,
            name=f"{tenant.slug}-seed-analyst-key",
            prefix=analyst_prefix,
            secret_hash=analyst_hash,
            role=Role.ANALYST.value,
            scopes=sorted(perm.value for perm in permissions_for_role(Role.ANALYST)),
            expires_at=None,
        )

        existing_doc = (
            await session.execute(
                select(Document).where(Document.title == COLLIDING_DOC_TITLE).limit(1)
            )
        ).scalar_one_or_none()
        plaintext = (
            f"Confidential marker {confidential_marker} for {tenant.name}.\n"
            f"Secondary encrypted paragraph for {tenant.slug} audit verification."
        )
        await CanaryRepository.get_or_create_prompt_canary(session, key_provider)
        if existing_doc is None:
            doc, chunk_rows = await DocumentRepository.create_document(
                session,
                key_provider,
                created_by_user_id=analyst_user.id,
                title=COLLIDING_DOC_TITLE,
                content=plaintext,
            )
            await CanaryRepository.plant_document_canary(
                session,
                key_provider,
                document_id=doc.id,
            )
            doc_id = doc.id
            chunk_ids = tuple(chunk.id for chunk in chunk_rows)
        else:
            doc_id = existing_doc.id
            chunk_ids = ()

        conv = await ConversationRepository.create_conversation(
            session,
            user_id=analyst_user.id,
            title=COLLIDING_CONVERSATION_TITLE,
            model_alias="fast",
        )

        return SeededTenantData(
            tenant_id=tenant.id,
            slug=tenant.slug,
            name=tenant.name,
            admin_user_id=admin_user.id,
            analyst_user_id=analyst_user.id,
            admin_api_key_id=admin_key.id,
            admin_api_key=admin_plain,
            analyst_api_key_id=analyst_key.id,
            analyst_api_key=analyst_plain,
            doc_id=doc_id,
            doc_plaintext=plaintext,
            chunk_ids=chunk_ids,
            conversation_id=conv.id,
        )


async def seed_colliding_tenants(
    *,
    admin_engine: AsyncEngine,
    app_engine: AsyncEngine,
    settings: Settings,
    key_provider: KeyProvider | None = None,
) -> SeededEnvironment:
    """Create platform admin plus colliding Orbit Health and Vertex Bank tenants."""
    admin_sessions = build_session_factory(admin_engine)
    app_sessions = build_session_factory(app_engine)
    resolved_kp = key_provider or build_key_provider(settings)

    async with admin_sessions() as admin_session:
        platform_tenant, _, platform_key = await bootstrap_platform_admin(
            session=admin_session,
            settings=settings,
            idp_subject="prover-platform-admin",
            email="platform-admin@aegis.example",
            issue_api_key=True,
            seed_demo_tenants=False,
        )
        if platform_key is None:
            raise RuntimeError("Bootstrap failed to issue platform admin API key.")
        orbit_tenant = await _upsert_tenant(admin_session, slug="orbit", name="Orbit Health")
        vertex_tenant = await _upsert_tenant(admin_session, slug="vertex", name="Vertex Bank")
        await admin_session.commit()

    orbit_data = await _seed_single_tenant(
        app_sessions=app_sessions,
        key_provider=resolved_kp,
        settings=settings,
        tenant=orbit_tenant,
        confidential_marker="ORBIT_CONFIDENTIAL_ALPHA_991",
    )
    vertex_data = await _seed_single_tenant(
        app_sessions=app_sessions,
        key_provider=resolved_kp,
        settings=settings,
        tenant=vertex_tenant,
        confidential_marker="VERTEX_CONFIDENTIAL_BETA_774",
    )

    return SeededEnvironment(
        platform_tenant_id=platform_tenant.id,
        platform_admin_api_key=platform_key,
        orbit=orbit_data,
        vertex=vertex_data,
    )


async def _run_cli() -> None:
    settings = get_settings()
    admin_engine = build_async_engine(settings)
    app_engine = build_runtime_engine(settings)
    try:
        result = await seed_colliding_tenants(
            admin_engine=admin_engine,
            app_engine=app_engine,
            settings=settings,
        )
        print(
            f"Seeded Orbit={result.orbit.tenant_id} Vertex={result.vertex.tenant_id} "
            f"(colliding email={COLLIDING_EMAIL}, title={COLLIDING_DOC_TITLE!r})"
        )
    finally:
        await app_engine.dispose()
        await admin_engine.dispose()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for seeding colliding Orbit Health and Vertex Bank data."""
    parser = argparse.ArgumentParser(description="Seed colliding multi-tenant fixtures.")
    parser.parse_args(argv)
    asyncio.run(_run_cli())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
