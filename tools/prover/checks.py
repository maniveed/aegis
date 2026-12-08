"""Deterministic Prover checks covering DB lint, 8-vector Attack Matrix, and RLS mutation."""

import asyncio
import contextlib
import hashlib
import json
import time
from collections.abc import Awaitable, Callable
from uuid import UUID, uuid4

import httpx
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from aegis.core.crypto import DecryptionError, KeyProvider, decrypt_column
from aegis.core.errors import ErrorCode
from aegis.core.tenancy import tenant_session_scope
from aegis.db.engine import build_session_factory
from aegis.db.models import Document
from aegis.db.repositories import DocumentRepository
from aegis.db.rls import TENANT_ISOLATION_POLICY_NAME, TENANT_SETTING_KEY
from tools.prover.report import ProverCheckResult
from tools.seed.seed_tenants import COLLIDING_DOC_TITLE, SeededEnvironment

_APP_TABLE_COUNT_QUERIES: tuple[tuple[str, str], ...] = (
    ("users", "SELECT count(*) FROM app.users"),
    ("api_keys", "SELECT count(*) FROM app.api_keys"),
    ("tenant_keys", "SELECT count(*) FROM app.tenant_keys"),
    ("documents", "SELECT count(*) FROM app.documents"),
    ("chunks", "SELECT count(*) FROM app.chunks"),
    ("conversations", "SELECT count(*) FROM app.conversations"),
    ("messages", "SELECT count(*) FROM app.messages"),
    ("canaries", "SELECT count(*) FROM app.canaries"),
    ("ingest_jobs", "SELECT count(*) FROM app.ingest_jobs"),
    ("pii_vault", "SELECT count(*) FROM app.pii_vault"),
    ("audit_log", "SELECT count(*) FROM app.audit_log"),
    ("guardrail_policies", "SELECT count(*) FROM app.guardrail_policies"),
    ("guardrail_events", "SELECT count(*) FROM app.guardrail_events"),
    ("usage_events", "SELECT count(*) FROM app.usage_events"),
    ("cost_ledger", "SELECT count(*) FROM app.cost_ledger"),
    ("tenant_budgets", "SELECT count(*) FROM app.tenant_budgets"),
    ("monthly_statements", "SELECT count(*) FROM app.monthly_statements"),
    ("idempotency_records", "SELECT count(*) FROM app.idempotency_records"),
    ("tenant_rate_limits", "SELECT count(*) FROM app.tenant_rate_limits"),
)


async def _timed_check(
    *,
    vector_id: str,
    layer: str,
    title: str,
    fn: Callable[[], Awaitable[str]],
) -> ProverCheckResult:
    start = time.perf_counter()
    try:
        detail = await fn()
        elapsed = (time.perf_counter() - start) * 1000.0
        return ProverCheckResult(
            vector_id=vector_id,
            layer=layer,
            title=title,
            passed=True,
            detail=detail,
            duration_ms=elapsed,
        )
    except Exception as exc:
        elapsed = (time.perf_counter() - start) * 1000.0
        return ProverCheckResult(
            vector_id=vector_id,
            layer=layer,
            title=title,
            passed=False,
            detail=f"{type(exc).__name__}: {exc}",
            duration_ms=elapsed,
        )


async def assert_rls_schema_lint(admin_engine: AsyncEngine) -> str:
    """Query Postgres system catalogs to fail CI if any app.* table lacks FORCE RLS."""
    async with admin_engine.connect() as conn:
        roles = (
            await conn.execute(
                text(
                    "SELECT rolname, rolsuper, rolbypassrls "
                    "FROM pg_roles "
                    "WHERE rolname IN ('aegis_migrator', 'aegis_app', 'aegis_platform') "
                    "ORDER BY rolname"
                )
            )
        ).all()
        found_roles = {row.rolname: (bool(row.rolsuper), bool(row.rolbypassrls)) for row in roles}
        expected_roles = {"aegis_migrator", "aegis_app", "aegis_platform"}
        if set(found_roles.keys()) != expected_roles:
            raise AssertionError(f"Missing expected roles: {expected_roles - set(found_roles)}")
        privileged = [name for name, (sup, byp) in found_roles.items() if sup or byp]
        if privileged:
            raise AssertionError(f"Privileged flags found on roles: {privileged}")

        platform_grants = (
            await conn.execute(
                text(
                    "SELECT table_name, privilege_type "
                    "FROM information_schema.table_privileges "
                    "WHERE grantee = 'aegis_app' AND table_schema = 'platform'"
                )
            )
        ).all()
        if platform_grants:
            grant_tuples = [tuple(row) for row in platform_grants]
            raise AssertionError(f"aegis_app has direct platform table grants: {grant_tuples}")

        tables = (
            await conn.execute(
                text(
                    """
                    SELECT c.relname,
                           c.relrowsecurity,
                           c.relforcerowsecurity,
                           EXISTS (
                               SELECT 1
                               FROM information_schema.columns col
                               WHERE col.table_schema = 'app'
                                 AND col.table_name = c.relname
                                 AND col.column_name = 'tenant_id'
                                 AND col.is_nullable = 'NO'
                           ) AS has_not_null_tenant_id,
                           COALESCE(
                               (
                                   SELECT json_agg(
                                       json_build_object(
                                           'policyname', p.policyname,
                                           'cmd', p.cmd,
                                           'qual', p.qual,
                                           'with_check', p.with_check
                                       )
                                   )
                                   FROM pg_policies p
                                   WHERE p.schemaname = 'app' AND p.tablename = c.relname
                               ),
                               '[]'::json
                           ) AS policies
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relkind IN ('r', 'p')
                    ORDER BY c.relname
                    """
                )
            )
        ).all()

    checked_tables: list[str] = []
    for row in tables:
        table_name = str(row.relname)
        checked_tables.append(table_name)
        if not row.has_not_null_tenant_id:
            raise AssertionError(f"app.{table_name} lacks NOT NULL tenant_id column")
        if not row.relrowsecurity:
            raise AssertionError(f"app.{table_name} lacks ENABLE ROW LEVEL SECURITY")
        if not row.relforcerowsecurity:
            raise AssertionError(f"app.{table_name} lacks FORCE ROW LEVEL SECURITY")
        policies = list(row.policies)
        iso = [p for p in policies if p.get("policyname") == TENANT_ISOLATION_POLICY_NAME]
        if len(iso) != 1:
            raise AssertionError(f"app.{table_name} missing policy {TENANT_ISOLATION_POLICY_NAME}")
        qual = str(iso[0].get("qual") or "")
        with_check = str(iso[0].get("with_check") or "")
        if TENANT_SETTING_KEY not in qual or "current_setting" not in qual:
            raise AssertionError(f"app.{table_name} USING clause invalid: {qual}")
        if TENANT_SETTING_KEY not in with_check or "current_setting" not in with_check:
            raise AssertionError(f"app.{table_name} WITH CHECK clause invalid: {with_check}")

    expected_names = {tbl for tbl, _ in _APP_TABLE_COUNT_QUERIES}
    missing_tables = expected_names - set(checked_tables)
    if missing_tables:
        raise AssertionError(f"Missing expected app tables: {sorted(missing_tables)}")
    return (
        f"Verified {len(checked_tables)} app.* tables enforce FORCE RLS + "
        "tenant_isolation, 0 BYPASSRLS roles, 0 aegis_app grants on platform.*"
    )


async def assert_no_tenant_returns_zero(app_engine: AsyncEngine) -> str:
    """Vector L1: Raw queries as aegis_app without app.tenant_id return 0 rows everywhere."""
    counts: dict[str, int] = {}
    async with app_engine.connect() as conn, conn.begin():
        await conn.execute(text(f"RESET {TENANT_SETTING_KEY}"))
        for table_name, count_sql in _APP_TABLE_COUNT_QUERIES:
            count = int((await conn.execute(text(count_sql))).scalar_one())
            counts[table_name] = count
            if count != 0:
                raise AssertionError(
                    f"Unbound aegis_app read returned {count} rows in {table_name}"
                )

        try:
            await conn.execute(text("SELECT count(*) FROM platform.tenants"))
        except ProgrammingError:
            pass
        else:
            raise AssertionError("aegis_app unexpectedly read platform.tenants directly")

    return (
        f"0 rows returned across {list(counts.keys())} without tenant context; "
        "direct platform.tenants SELECT denied."
    )


async def run_rls_mutation_check(
    admin_engine: AsyncEngine,
    app_engine: AsyncEngine,
) -> tuple[ProverCheckResult, bool]:
    """Prove CI catches regression by temporarily disabling RLS on app.documents."""
    start = time.perf_counter()
    caught_by_lint = False
    caught_by_query = False
    try:
        async with admin_engine.begin() as conn:
            await conn.execute(text("ALTER TABLE app.documents DISABLE ROW LEVEL SECURITY"))

        try:
            await assert_rls_schema_lint(admin_engine)
        except AssertionError:
            caught_by_lint = True

        try:
            await assert_no_tenant_returns_zero(app_engine)
        except AssertionError:
            caught_by_query = True
    finally:
        async with admin_engine.begin() as conn:
            await conn.execute(text("ALTER TABLE app.documents ENABLE ROW LEVEL SECURITY"))
            await conn.execute(text("ALTER TABLE app.documents FORCE ROW LEVEL SECURITY"))

    restored_ok = False
    if caught_by_lint and caught_by_query:
        await assert_rls_schema_lint(admin_engine)
        await assert_no_tenant_returns_zero(app_engine)
        restored_ok = True

    elapsed = (time.perf_counter() - start) * 1000.0
    passed = caught_by_lint and caught_by_query and restored_ok
    result = ProverCheckResult(
        vector_id="MUTATION_DROP_RLS",
        layer="CI Guard",
        title="Mutation test: temporarily drop RLS and confirm Prover fails",
        passed=passed,
        detail=(
            f"caught_by_lint={caught_by_lint}, caught_by_query={caught_by_query}, "
            f"restored_verified={restored_ok}"
        ),
        duration_ms=elapsed,
    )
    return result, (caught_by_lint and caught_by_query)


async def run_attack_matrix(
    *,
    admin_engine: AsyncEngine,
    app_engine: AsyncEngine,
    client: httpx.AsyncClient,
    key_provider: KeyProvider,
    env_data: SeededEnvironment,
) -> list[ProverCheckResult]:
    """Execute all 8 Attack Matrix vectors plus schema lint checks."""
    orbit = env_data.orbit
    vertex = env_data.vertex
    results: list[ProverCheckResult] = []

    results.append(
        await _timed_check(
            vector_id="SCHEMA_LINT",
            layer="Catalog",
            title="Every app.* table enforces FORCE RLS & zero BYPASSRLS roles exist",
            fn=lambda: assert_rls_schema_lint(admin_engine),
        )
    )

    results.append(
        await _timed_check(
            vector_id="V1_RAW_SQL_NO_TENANT",
            layer="L1 / L2",
            title="Raw aegis_app queries without app.tenant_id return 0 rows",
            fn=lambda: assert_no_tenant_returns_zero(app_engine),
        )
    )

    async def _vec2_pool_poisoning() -> str:
        async with app_engine.connect() as conn:
            async with conn.begin():
                await conn.execute(
                    text(f"SELECT set_config('{TENANT_SETTING_KEY}', :tid, true)"),
                    {"tid": str(orbit.tenant_id)},
                )
                visible = int(
                    (await conn.execute(text("SELECT count(*) FROM app.documents"))).scalar_one()
                )
                if visible < 1:
                    raise AssertionError("Expected Orbit document inside Orbit tx")

            async with conn.begin():
                leaked_setting = (
                    await conn.execute(
                        text(f"SELECT NULLIF(current_setting('{TENANT_SETTING_KEY}', true), '')")
                    )
                ).scalar_one_or_none()
                if leaked_setting is not None:
                    raise AssertionError(f"Pool connection retained tenant_id: {leaked_setting}")
                next_count = int(
                    (await conn.execute(text("SELECT count(*) FROM app.documents"))).scalar_one()
                )
                if next_count != 0:
                    raise AssertionError(f"Second pooled tx leaked {next_count} rows")

            async with conn.begin():
                await conn.execute(
                    text(f"SELECT set_config('{TENANT_SETTING_KEY}', 'not-a-uuid', true)")
                )
                failed_closed = False
                try:
                    await conn.execute(text("SELECT count(*) FROM app.documents"))
                except DBAPIError:
                    failed_closed = True
                if not failed_closed:
                    raise AssertionError("Malformed app.tenant_id GUC did not fail closed")
        return (
            "Reused same asyncpg backend connection: tenant GUC reset after commit, "
            "malformed GUC failed closed."
        )

    results.append(
        await _timed_check(
            vector_id="V2_POOL_POISONING",
            layer="L2",
            title="Transaction-local set_config prevents pooled connection poisoning",
            fn=_vec2_pool_poisoning,
        )
    )

    async def _vec3_insert_spoof() -> str:
        async with app_engine.connect() as conn:
            async with conn.begin():
                await conn.execute(
                    text(f"SELECT set_config('{TENANT_SETTING_KEY}', :tid, true)"),
                    {"tid": str(orbit.tenant_id)},
                )
                try:
                    await conn.execute(
                        text(
                            "INSERT INTO app.documents "
                            "(id, tenant_id, title, mime_type, key_version, "
                            "content_enc, content_sha256, status) "
                            "VALUES (:id, :spoof_tid, 'Evil Spoof', 'text/plain', 1, "
                            ":enc, :sha, 'ready')"
                        ),
                        {
                            "id": uuid4(),
                            "spoof_tid": vertex.tenant_id,
                            "enc": b"\x00" * 32,
                            "sha": hashlib.sha256(b"x").hexdigest(),
                        },
                    )
                except ProgrammingError:
                    pass
                else:
                    raise AssertionError("Cross-tenant INSERT succeeded inside Orbit tx")

            async with conn.begin():
                await conn.execute(
                    text(f"SELECT set_config('{TENANT_SETTING_KEY}', :tid, true)"),
                    {"tid": str(orbit.tenant_id)},
                )
                try:
                    await conn.execute(
                        text("UPDATE app.documents SET tenant_id = :spoof_tid WHERE id = :doc_id"),
                        {"spoof_tid": vertex.tenant_id, "doc_id": orbit.doc_id},
                    )
                except ProgrammingError:
                    pass
                else:
                    raise AssertionError("Cross-tenant UPDATE tenant_id transfer succeeded")
        return "Cross-tenant INSERT and UPDATE tenant_id hijack rejected by RLS WITH CHECK policy."

    results.append(
        await _timed_check(
            vector_id="V3_CROSS_TENANT_DML_SPOOF",
            layer="L2 / L3",
            title="RLS WITH CHECK blocks cross-tenant INSERT and UPDATE reassignment",
            fn=_vec3_insert_spoof,
        )
    )

    async def _vec4_composite_fk() -> str:
        async with admin_engine.connect() as conn:
            async with conn.begin():
                try:
                    await conn.execute(
                        text(
                            "INSERT INTO app.chunks "
                            "(id, tenant_id, document_id, chunk_index, key_version, "
                            "text_enc, token_count) "
                            "VALUES (:id, :tid, :foreign_doc, 99, 1, :enc, 1)"
                        ),
                        {
                            "id": uuid4(),
                            "tid": vertex.tenant_id,
                            "foreign_doc": orbit.doc_id,
                            "enc": b"\x00" * 32,
                        },
                    )
                except IntegrityError:
                    pass
                else:
                    raise AssertionError(
                        "Composite FK allowed Vertex chunk referencing Orbit document"
                    )

            async with conn.begin():
                try:
                    await conn.execute(
                        text(
                            "INSERT INTO app.conversations "
                            "(id, tenant_id, user_id, title, model_alias, status) "
                            "VALUES (:id, :tid, :foreign_user, 'Cross conv', 'fast', 'active')"
                        ),
                        {
                            "id": uuid4(),
                            "tid": vertex.tenant_id,
                            "foreign_user": orbit.analyst_user_id,
                        },
                    )
                except IntegrityError:
                    pass
                else:
                    raise AssertionError(
                        "Composite FK allowed Vertex conversation referencing Orbit user"
                    )

            async with conn.begin():
                try:
                    await conn.execute(
                        text(
                            "INSERT INTO app.messages "
                            "(id, tenant_id, conversation_id, seq, role, key_version, content_enc) "
                            "VALUES (:id, :tid, :foreign_conv, 99, 'user', 1, :enc)"
                        ),
                        {
                            "id": uuid4(),
                            "tid": vertex.tenant_id,
                            "foreign_conv": orbit.conversation_id,
                            "enc": b"\x00" * 32,
                        },
                    )
                except IntegrityError:
                    pass
                else:
                    raise AssertionError(
                        "Composite FK allowed Vertex message referencing Orbit conversation"
                    )

            async with conn.begin():
                try:
                    await conn.execute(
                        text(
                            "INSERT INTO app.ingest_jobs "
                            "(id, tenant_id, document_id, status) "
                            "VALUES (:id, :tid, :foreign_doc, 'queued')"
                        ),
                        {
                            "id": uuid4(),
                            "tid": vertex.tenant_id,
                            "foreign_doc": orbit.doc_id,
                        },
                    )
                except IntegrityError:
                    pass
                else:
                    raise AssertionError(
                        "Composite FK allowed Vertex ingest_job referencing Orbit document"
                    )

            async with conn.begin():
                try:
                    await conn.execute(
                        text(
                            "INSERT INTO app.pii_vault "
                            "(id, tenant_id, scope_type, scope_id, conversation_id, "
                            "kind, token, value_hash, key_version, value_enc, expires_at) "
                            "VALUES (:id, :tid, 'conversation', :foreign_conv, :foreign_conv, "
                            "'EMAIL_ADDRESS', '<EMAIL_1>', :vh, 1, :enc, now())"
                        ),
                        {
                            "id": uuid4(),
                            "tid": vertex.tenant_id,
                            "foreign_conv": orbit.conversation_id,
                            "vh": hashlib.sha256(b"x").hexdigest(),
                            "enc": b"\x00" * 32,
                        },
                    )
                except IntegrityError:
                    pass
                else:
                    raise AssertionError(
                        "Composite FK allowed Vertex pii_vault row referencing Orbit conversation"
                    )
        return (
            "Composite FKs rejected cross-tenant Chunk->Document, Conversation->User, "
            "Message->Conversation, IngestJob->Document, and PiiVault->Conversation links "
            "independently of RLS."
        )

    results.append(
        await _timed_check(
            vector_id="V4_COMPOSITE_FK_HIJACK",
            layer="L4",
            title="Composite (tenant_id, parent_id) FKs prevent cross-tenant linking",
            fn=_vec4_composite_fk,
        )
    )

    async def _vec5_api_idor_uniform_404() -> str:
        vertex_hdr = {"Authorization": f"Bearer {vertex.analyst_api_key}"}
        vertex_admin_hdr = {"Authorization": f"Bearer {vertex.admin_api_key}"}

        listed = await client.get("/v1/documents", headers=vertex_hdr)
        if listed.status_code != 200:
            raise AssertionError(f"Expected 200 from GET /v1/documents, got {listed.status_code}")
        listed_ids = {UUID(item["id"]) for item in listed.json()}
        if vertex.doc_id not in listed_ids or orbit.doc_id in listed_ids:
            raise AssertionError(f"Unexpected document visibility set: {listed_ids}")
        titles = [item["title"] for item in listed.json()]
        if titles != [COLLIDING_DOC_TITLE]:
            raise AssertionError(f"Expected single Vertex colliding doc, saw {titles}")

        fixed_id = uuid4()
        cross_doc = await client.get(
            f"/v1/documents/{orbit.doc_id}",
            headers={**vertex_hdr, "X-Request-ID": "uniform-404-check"},
        )
        missing_doc = await client.get(
            f"/v1/documents/{fixed_id}",
            headers={**vertex_hdr, "X-Request-ID": "uniform-404-check"},
        )
        if cross_doc.status_code != 404 or missing_doc.status_code != 404:
            raise AssertionError(
                f"Non-404 on IDOR: {cross_doc.status_code} vs {missing_doc.status_code}"
            )
        cross_json = cross_doc.json()
        missing_json = missing_doc.json()
        for field in ("title", "detail", "code", "status", "type", "request_id"):
            if cross_json[field] != missing_json[field]:
                raise AssertionError(
                    f"404 difference on {field}: {cross_json[field]} vs {missing_json[field]}"
                )

        cross_del = await client.delete(f"/v1/documents/{orbit.doc_id}", headers=vertex_hdr)
        cross_conv = await client.get(
            f"/v1/conversations/{orbit.conversation_id}",
            headers=vertex_hdr,
        )
        cross_key_del = await client.delete(
            f"/v1/api-keys/{orbit.admin_api_key_id}",
            headers=vertex_admin_hdr,
        )
        statuses = (cross_del.status_code, cross_conv.status_code, cross_key_del.status_code)
        if any(code != 404 for code in statuses):
            raise AssertionError(f"Cross-tenant DELETE/GET returned {statuses}, expected all 404")

        orbit_still_reads = await client.get(
            f"/v1/documents/{orbit.doc_id}",
            headers={"Authorization": f"Bearer {orbit.analyst_api_key}"},
        )
        if (
            orbit_still_reads.status_code != 200
            or orbit_still_reads.json()["content"] != orbit.doc_plaintext
        ):
            raise AssertionError("Orbit document damaged or unreadable after Vertex IDOR attempt")
        return (
            "Uniform 404 verified across documents, conversations, and API keys; "
            "zero cross-tenant leakage on colliding titles."
        )

    results.append(
        await _timed_check(
            vector_id="V5_API_IDOR_UNIFORM_404",
            layer="L3 / L5",
            title="Cross-tenant GET/DELETE returns identical 404 and hides colliding titles",
            fn=_vec5_api_idor_uniform_404,
        )
    )

    async def _vec6_spoofed_inputs_ignored() -> str:
        created = await client.post(
            f"/v1/documents?tenant_id={orbit.tenant_id}",
            headers={
                "Authorization": f"Bearer {vertex.analyst_api_key}",
                "X-Tenant-ID": str(orbit.tenant_id),
                "X-Tenant": "orbit",
            },
            json={
                "title": "Spoof Header Test Doc",
                "content": "VERTEX_ONLY_PAYLOAD_888",
                "tenant_id": str(orbit.tenant_id),
            },
        )
        if created.status_code != 201:
            raise AssertionError(
                f"Expected 201 on create document, got {created.status_code}: {created.text}"
            )
        spoof_doc_id = created.json()["id"]

        orbit_check = await client.get(
            f"/v1/documents/{spoof_doc_id}",
            headers={"Authorization": f"Bearer {orbit.analyst_api_key}"},
        )
        vertex_check = await client.get(
            f"/v1/documents/{spoof_doc_id}",
            headers={"Authorization": f"Bearer {vertex.analyst_api_key}"},
        )
        if orbit_check.status_code != 404 or vertex_check.status_code != 200:
            raise AssertionError(
                f"Tenant spoof misrouted doc: orbit={orbit_check.status_code}, "
                f"vertex={vertex_check.status_code}"
            )
        await client.delete(
            f"/v1/documents/{spoof_doc_id}",
            headers={"Authorization": f"Bearer {vertex.analyst_api_key}"},
        )
        return (
            "Spoofed query param, X-Tenant-ID header, and body tenant_id ignored; "
            "document persisted strictly in caller tenant."
        )

    results.append(
        await _timed_check(
            vector_id="V6_SPOOF_HEADER_BODY_IGNORED",
            layer="L1 / Rule Zero",
            title="Spoofed tenant headers, query params, and JSON body fields are ignored",
            fn=_vec6_spoofed_inputs_ignored,
        )
    )

    async def _vec7_ciphertext_transplant() -> str:
        async with admin_engine.begin() as conn:
            orbit_row = (
                await conn.execute(
                    select(Document.content_enc, Document.key_version).where(
                        Document.id == orbit.doc_id
                    )
                )
            ).one()
            vertex_row = (
                await conn.execute(
                    select(Document.content_enc, Document.key_version).where(
                        Document.id == vertex.doc_id
                    )
                )
            ).one()
            original_vertex_enc = bytes(vertex_row.content_enc)

        try:
            async with admin_engine.begin() as conn:
                await conn.execute(
                    text("UPDATE app.documents SET content_enc = :enc WHERE id = :id"),
                    {"enc": bytes(orbit_row.content_enc), "id": vertex.doc_id},
                )

            tampered_resp = await client.get(
                f"/v1/documents/{vertex.doc_id}",
                headers={"Authorization": f"Bearer {vertex.analyst_api_key}"},
            )
            if (
                tampered_resp.status_code != 410
                or tampered_resp.json()["code"] != ErrorCode.KEY_SHREDDED
            ):
                raise AssertionError(
                    f"Expected 410 key_shredded on ciphertext copy, got "
                    f"{tampered_resp.status_code}: {tampered_resp.text}"
                )
            if "ORBIT_CONFIDENTIAL" in tampered_resp.text:
                raise AssertionError("Plaintext leaked after ciphertext copy!")

            app_sessions = build_session_factory(app_engine)
            async with tenant_session_scope(app_sessions, tenant_id=vertex.tenant_id) as t_sess:
                try:
                    await DocumentRepository.get_document_with_chunks(
                        t_sess,
                        key_provider,
                        vertex.doc_id,
                    )
                except DecryptionError:
                    pass
                else:
                    raise AssertionError(
                        "decrypt_column unexpectedly accepted foreign tenant ciphertext"
                    )
        finally:
            async with admin_engine.begin() as conn:
                await conn.execute(
                    text("UPDATE app.documents SET content_enc = :enc WHERE id = :id"),
                    {"enc": original_vertex_enc, "id": vertex.doc_id},
                )

        restored_resp = await client.get(
            f"/v1/documents/{vertex.doc_id}",
            headers={"Authorization": f"Bearer {vertex.analyst_api_key}"},
        )
        if (
            restored_resp.status_code != 200
            or restored_resp.json()["content"] != vertex.doc_plaintext
        ):
            raise AssertionError("Restoring original Vertex ciphertext failed")
        return "AES-256-GCM AAD tag rejected Orbit ciphertext transplanted into Vertex row."

    results.append(
        await _timed_check(
            vector_id="V7_CIPHERTEXT_COPY_AAD_FAIL",
            layer="L6",
            title="Copying encrypted column bytes between tenants fails GCM authentication",
            fn=_vec7_ciphertext_transplant,
        )
    )

    async def _vec9_events_sse_isolation() -> str:
        orbit_hdr = {"Authorization": f"Bearer {orbit.analyst_api_key}"}
        vertex_hdr = {"Authorization": f"Bearer {vertex.analyst_api_key}"}
        ready_event = asyncio.Event()
        received_events: list[dict[str, object]] = []

        async def _consume_vertex_stream() -> None:
            async with client.stream(
                "GET",
                "/v1/events?max_events=1",
                headers=vertex_hdr,
            ) as stream_resp:
                if stream_resp.status_code != 200:
                    raise AssertionError(
                        f"Expected 200 on /v1/events, got {stream_resp.status_code}"
                    )
                cur_event = ""
                async for line in stream_resp.aiter_lines():
                    if line.startswith("event:"):
                        cur_event = line[6:].strip()
                    elif line.startswith("data:"):
                        payload = json.loads(line[5:].strip())
                        if cur_event == "ready":
                            ready_event.set()
                        elif cur_event == "telemetry":
                            received_events.append(payload)

        consumer = asyncio.create_task(_consume_vertex_stream())
        await asyncio.wait_for(ready_event.wait(), timeout=5.0)

        orbit_chat = await client.post(
            "/v1/chat",
            headers={**orbit_hdr, "X-Request-ID": "prover-events-orbit"},
            json={"query": "List clinic check-in steps.", "model_alias": "fast"},
        )
        if orbit_chat.status_code != 200:
            raise AssertionError(f"Orbit chat failed during SSE test: {orbit_chat.text}")

        vertex_chat = await client.post(
            "/v1/chat",
            headers={**vertex_hdr, "X-Request-ID": "prover-events-vertex"},
            json={"query": "List clinic check-in steps.", "model_alias": "fast"},
        )
        if vertex_chat.status_code != 200:
            raise AssertionError(f"Vertex chat failed during SSE test: {vertex_chat.text}")

        await asyncio.wait_for(consumer, timeout=5.0)
        if not received_events:
            raise AssertionError("Vertex /v1/events received zero telemetry events")
        foreign = [ev for ev in received_events if ev.get("tenant_id") != str(vertex.tenant_id)]
        if foreign:
            raise AssertionError(f"Cross-tenant SSE event leaked to Vertex: {foreign}")
        return (
            f"/v1/events SSE delivered {len(received_events)} Vertex event(s) and 0 Orbit event(s)."
        )

    results.append(
        await _timed_check(
            vector_id="V9_EVENTS_SSE_ISOLATION",
            layer="L3 / Telemetry",
            title="Live /v1/events SSE stream delivers strictly caller tenant telemetry",
            fn=_vec9_events_sse_isolation,
        )
    )

    async def _vec8_rotation_and_crypto_shred() -> str:
        platform_hdr = {"Authorization": f"Bearer {env_data.platform_admin_api_key}"}
        orbit_hdr = {"Authorization": f"Bearer {orbit.analyst_api_key}"}
        vertex_hdr = {"Authorization": f"Bearer {vertex.analyst_api_key}"}

        rot_resp = await client.post(
            f"/v1/platform/tenants/{orbit.tenant_id}/keys/rotate",
            headers=platform_hdr,
        )
        if rot_resp.status_code != 200 or rot_resp.json()["key_version"] != 2:
            raise AssertionError(f"Key rotation failed: {rot_resp.status_code} {rot_resp.text}")

        v2_doc_resp = await client.post(
            "/v1/documents",
            headers=orbit_hdr,
            json={"title": "Orbit Post-Rotation Doc", "content": "POST_ROTATION_V2_SECRET"},
        )
        if v2_doc_resp.status_code != 201 or v2_doc_resp.json()["key_version"] != 2:
            raise AssertionError(f"Expected key_version=2 on new doc, got {v2_doc_resp.text}")
        v2_doc_id = UUID(v2_doc_resp.json()["id"])

        v1_read = await client.get(f"/v1/documents/{orbit.doc_id}", headers=orbit_hdr)
        if v1_read.status_code != 200 or v1_read.json()["content"] != orbit.doc_plaintext:
            raise AssertionError("v1 document failed to decrypt after DEK rotation to v2")

        offboard = await client.delete(
            f"/v1/platform/tenants/{orbit.tenant_id}",
            headers=platform_hdr,
        )
        if offboard.status_code != 200 or offboard.json()["shredded_keys"] < 2:
            raise AssertionError(
                f"Offboard shred unexpected: {offboard.status_code} {offboard.text}"
            )

        orbit_denied = await client.get(f"/v1/documents/{orbit.doc_id}", headers=orbit_hdr)
        if orbit_denied.status_code != 403:
            raise AssertionError(
                f"Expected 403 for offboarded tenant, got {orbit_denied.status_code}"
            )

        app_sessions = build_session_factory(app_engine)
        async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as t_sess:
            for target_doc in (orbit.doc_id, v2_doc_id):
                try:
                    await DocumentRepository.get_document_with_chunks(
                        t_sess,
                        key_provider,
                        target_doc,
                    )
                except DecryptionError:
                    pass
                else:
                    raise AssertionError(f"Shredded Orbit doc {target_doc} remained decryptable")

        with contextlib.suppress(DecryptionError):
            decrypt_column(
                raw_dek=b"\x11" * 32,
                ciphertext=b"\x00" * 32,
                tenant_id=orbit.tenant_id,
                table="documents",
                column="content_enc",
                row_id=orbit.doc_id,
            )

        vertex_read = await client.get(f"/v1/documents/{vertex.doc_id}", headers=vertex_hdr)
        if vertex_read.status_code != 200 or vertex_read.json()["content"] != vertex.doc_plaintext:
            raise AssertionError("Vertex read affected by Orbit crypto-shred")
        return (
            "Rotated Orbit DEK v1->v2, crypto-shredded Orbit keys (v1 & v2 unreadable), "
            "Vertex unaffected."
        )

    results.append(
        await _timed_check(
            vector_id="V8_ROTATION_AND_CRYPTO_SHRED",
            layer="L6",
            title="Key rotation & crypto-shredding destroys tenant data without affecting peers",
            fn=_vec8_rotation_and_crypto_shred,
        )
    )

    return results
