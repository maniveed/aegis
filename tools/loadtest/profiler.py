"""Database seeder, EXPLAIN (ANALYZE, BUFFERS), cProfile, and ledger cost tools for load tests."""

import asyncio
import cProfile
import io
import json
import pstats
import secrets
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
import yaml
from sqlalchemy import event, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from aegis.core.api_keys import generate_api_key
from aegis.core.config import Settings, get_settings
from aegis.core.crypto import build_key_provider
from aegis.core.rbac import Role, permissions_for_role
from aegis.core.tenancy import tenant_session_scope
from aegis.cost.budgets import upsert_tenant_budget
from aegis.cost.rating import rate_pending_usage_events
from aegis.db.engine import (
    build_async_engine,
    build_platform_engine,
    build_runtime_engine,
    build_session_factory,
)
from aegis.db.models import (
    CostLedger,
    Document,
    GuardrailPolicy,
    Tenant,
    TenantRateLimit,
    UsageEvent,
    User,
)
from aegis.guard.policy_service import DEFAULT_POLICY_YAML, sign_policy_yaml
from aegis.llm.embeddings import deterministic_embed
from aegis.llm.mock import MockLLMProvider
from aegis.llm.router import LLMRouter
from aegis.main import create_app
from aegis.rag.retriever import hybrid_retrieve_with_usage
from tools.loadtest.models import ExplainSummary, HotspotFrame
from tools.prover.transport import StreamingASGITransport
from tools.seed.seed_tenants import COLLIDING_DOC_TITLE, seed_colliding_tenants

_SYNTHETIC_LOAD_DOCS: tuple[tuple[str, str], ...] = (
    (
        "Oncology Intake SOP",
        "Orbit Health oncology clinic intake operates Monday through Saturday from 07:30 to 18:00. "
        "Patients must carry photo verification and referral tracking IDs.",
    ),
    (
        "Regional Branch Security Addendum",
        "Q3 Strategic Risk Memo guidance requires quarterly encryption key rotation reviews and "
        "monthly access reconciliation across regional branches.",
    ),
    (
        "Follow-up Appointment Guidelines",
        "Standard appointment scheduling guidelines assign follow-up care windows within 14 days "
        "with asynchronous telehealth escalation support.",
    ),
    (
        "Compliance Archive Retention Schedule",
        "Encrypted compliance audit summaries retain Merkle root anchors for seven years across "
        "append-only WORM storage buckets.",
    ),
)


@dataclass(frozen=True, slots=True)
class LoadCredentials:
    """Ephemeral seeded credentials and tenant identifiers returned for one load run."""

    orbit_tenant_id: UUID
    vertex_tenant_id: UUID
    guards_off_tenant_id: UUID
    noisy_a_tenant_id: UUID
    steady_b_tenant_id: UUID
    orbit_api_key: str
    vertex_api_key: str
    guards_off_api_key: str
    noisy_a_api_key: str
    steady_b_api_key: str


async def _upsert_tenant_row(admin_session: AsyncSession, *, slug: str, name: str) -> Tenant:
    existing = (
        await admin_session.execute(select(Tenant).where(Tenant.slug == slug))
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    row = Tenant(
        id=uuid4(),
        slug=slug,
        name=name,
        status="active",
        plan="enterprise",
        region="ap-south-1",
    )
    admin_session.add(row)
    await admin_session.flush()
    return row


async def _ensure_load_tenant_resources(
    *,
    app_engine: AsyncEngine,
    settings: Settings,
    tenant_id: UUID,
    slug: str,
    rpm_limit: int,
    tpm_limit: int,
    burst_pct: int,
    wfq_weight: int,
    concurrent_llm_limit: int,
    disable_guardrails: bool = False,
    seed_docs_count: int = 8,
) -> str:
    """Provision analyst API key, quota profile, budget, docs, and policy for load tenant."""
    sessions = build_session_factory(app_engine)
    key_provider = build_key_provider(settings)
    pepper = settings.api_key_pepper.get_secret_value()

    async with tenant_session_scope(sessions, tenant_id=tenant_id) as session:
        user = (
            await session.execute(
                select(User).where(User.tenant_id == tenant_id, User.idp_subject == f"load-{slug}")
            )
        ).scalar_one_or_none()
        if user is None:
            user = User(
                id=uuid4(),
                tenant_id=tenant_id,
                idp_subject=f"load-{slug}",
                email=f"load-{slug}@aegis.example",
                display_name=f"Load {slug}",
                role=Role.ANALYST.value,
                status="active",
            )
            session.add(user)
            await session.flush()

        plain, prefix, secret_hash = generate_api_key(pepper)
        from aegis.db.repositories import ApiKeyRepository, DocumentRepository

        await ApiKeyRepository.create_key(
            session,
            created_by_user_id=user.id,
            name=f"{slug}-load-key-{secrets.token_hex(4)}",
            prefix=prefix,
            secret_hash=secret_hash,
            role=Role.ANALYST.value,
            scopes=sorted(perm.value for perm in permissions_for_role(Role.ANALYST)),
            expires_at=None,
        )

        # Upsert generous/controlled quota profile and monthly budget cleanly under RLS.
        stmt_rl = (
            pg_insert(TenantRateLimit)
            .values(
                id=uuid4(),
                tenant_id=tenant_id,
                rpm_limit=rpm_limit,
                tpm_limit=tpm_limit,
                burst_pct=burst_pct,
                wfq_weight=wfq_weight,
                concurrent_llm_limit=concurrent_llm_limit,
            )
            .on_conflict_do_update(
                constraint="uq_tenant_rate_limits_tenant",
                set_={
                    "rpm_limit": rpm_limit,
                    "tpm_limit": tpm_limit,
                    "burst_pct": burst_pct,
                    "wfq_weight": wfq_weight,
                    "concurrent_llm_limit": concurrent_llm_limit,
                },
            )
        )
        await session.execute(stmt_rl)
        await upsert_tenant_budget(
            session,
            monthly_limit_micros=500_000_000_000,
            alert_threshold_pct=90,
            exceed_action="block",
            degrade_model_alias="fast",
            updated_by_user_id=user.id,
        )

        # Seed multiple encrypted chunks so vector + FTS run over realistic rows.
        existing_docs = (await session.execute(select(Document.title))).scalars().all()
        existing_titles = set(existing_docs)
        for idx in range(seed_docs_count):
            base_title, base_body = _SYNTHETIC_LOAD_DOCS[idx % len(_SYNTHETIC_LOAD_DOCS)]
            title = f"{base_title} #{idx + 1}"
            if title not in existing_titles:
                await DocumentRepository.create_document(
                    session,
                    key_provider,
                    created_by_user_id=user.id,
                    title=title,
                    content=f"{base_body}\nDocument sequence #{idx + 1} for tenant {slug}.",
                )

        if disable_guardrails:
            raw_pol = yaml.safe_load(DEFAULT_POLICY_YAML)
            if not isinstance(raw_pol, dict):
                raise RuntimeError("DEFAULT_POLICY_YAML invalid")
            raw_pol["input"]["normalizer_enabled"] = False
            raw_pol["input"]["rules"]["enabled"] = False
            raw_pol["input"]["classifier"]["enabled"] = False
            raw_pol["retrieval"]["spotlight"] = False
            raw_pol["retrieval"]["ingest_scan_enabled"] = False
            raw_pol["output"]["enabled"] = False
            pol_yaml = yaml.safe_dump(raw_pol, sort_keys=False)
            sig = sign_policy_yaml(
                settings.effective_guardrail_signing_secret(),
                tenant_id=tenant_id,
                version=99,
                policy_yaml=pol_yaml,
            )
            await session.execute(
                update(GuardrailPolicy)
                .where(GuardrailPolicy.tenant_id == tenant_id, GuardrailPolicy.version != 99)
                .values(is_active=False)
            )
            stmt_pol = (
                pg_insert(GuardrailPolicy)
                .values(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    version=99,
                    policy_yaml=pol_yaml,
                    signature_hmac=sig,
                    is_active=True,
                )
                .on_conflict_do_update(
                    constraint="uq_guardrail_policies_tenant_version",
                    set_={"policy_yaml": pol_yaml, "signature_hmac": sig, "is_active": True},
                )
            )
            await session.execute(stmt_pol)

    return plain


async def seed_load_environment(settings: Settings | None = None) -> LoadCredentials:
    """Seed colliding base tenants plus isolated load-test quota profiles cleanly."""
    cfg = settings or get_settings()
    admin_engine = build_async_engine(cfg)
    app_engine = build_runtime_engine(cfg)
    try:
        seeded = await seed_colliding_tenants(
            admin_engine=admin_engine,
            app_engine=app_engine,
            settings=cfg,
        )
        admin_sessions = build_session_factory(admin_engine)
        async with admin_sessions() as admin_sess:
            # Ensure pg_stat_statements extension is active when available in PostgreSQL image.
            try:
                await admin_sess.execute(text("CREATE EXTENSION IF NOT EXISTS pg_stat_statements"))
            except Exception:
                await admin_sess.rollback()
            t_off = await _upsert_tenant_row(
                admin_sess, slug="load-guards-off", name="Load Guards Off"
            )
            t_noisy = await _upsert_tenant_row(admin_sess, slug="load-noisy", name="Load Noisy A")
            t_steady = await _upsert_tenant_row(
                admin_sess, slug="load-steady", name="Load Steady B"
            )
            await admin_sess.commit()

        orbit_key = await _ensure_load_tenant_resources(
            app_engine=app_engine,
            settings=cfg,
            tenant_id=seeded.orbit.tenant_id,
            slug="orbit",
            rpm_limit=100_000,
            tpm_limit=100_000_000,
            burst_pct=200,
            wfq_weight=300,
            concurrent_llm_limit=256,
            seed_docs_count=20,
        )
        vertex_key = await _ensure_load_tenant_resources(
            app_engine=app_engine,
            settings=cfg,
            tenant_id=seeded.vertex.tenant_id,
            slug="vertex",
            rpm_limit=100_000,
            tpm_limit=100_000_000,
            burst_pct=200,
            wfq_weight=300,
            concurrent_llm_limit=256,
            seed_docs_count=20,
        )
        off_key = await _ensure_load_tenant_resources(
            app_engine=app_engine,
            settings=cfg,
            tenant_id=t_off.id,
            slug="load-guards-off",
            rpm_limit=100_000,
            tpm_limit=100_000_000,
            burst_pct=200,
            wfq_weight=300,
            concurrent_llm_limit=256,
            disable_guardrails=True,
            seed_docs_count=12,
        )
        noisy_key = await _ensure_load_tenant_resources(
            app_engine=app_engine,
            settings=cfg,
            tenant_id=t_noisy.id,
            slug="load-noisy",
            rpm_limit=60,
            tpm_limit=100_000,
            burst_pct=100,
            wfq_weight=20,
            concurrent_llm_limit=2,
            seed_docs_count=8,
        )
        steady_key = await _ensure_load_tenant_resources(
            app_engine=app_engine,
            settings=cfg,
            tenant_id=t_steady.id,
            slug="load-steady",
            rpm_limit=50_000,
            tpm_limit=50_000_000,
            burst_pct=200,
            wfq_weight=500,
            concurrent_llm_limit=128,
            seed_docs_count=8,
        )
        return LoadCredentials(
            orbit_tenant_id=seeded.orbit.tenant_id,
            vertex_tenant_id=seeded.vertex.tenant_id,
            guards_off_tenant_id=t_off.id,
            noisy_a_tenant_id=t_noisy.id,
            steady_b_tenant_id=t_steady.id,
            orbit_api_key=orbit_key,
            vertex_api_key=vertex_key,
            guards_off_api_key=off_key,
            noisy_a_api_key=noisy_key,
            steady_b_api_key=steady_key,
        )
    finally:
        await app_engine.dispose()
        await admin_engine.dispose()


async def capture_explain_and_pg_stats(
    *,
    settings: Settings,
    orbit_tenant_id: UUID,
    label: str,
) -> tuple[ExplainSummary, tuple[dict[str, float | int | str], ...]]:
    """Measure retrieval SQL round-trips, EXPLAIN (ANALYZE, BUFFERS), & top pg_stat_statements."""
    admin_engine = build_async_engine(settings)
    app_engine = build_runtime_engine(settings)
    key_provider = build_key_provider(settings)
    router = LLMRouter(providers={"mock": MockLLMProvider(mode="echo")}, default_provider="mock")

    query_count = 0

    def _count_queries(*_args: Any) -> None:
        nonlocal query_count
        query_count += 1

    event.listen(app_engine.sync_engine, "before_cursor_execute", _count_queries)
    try:
        sessions = build_session_factory(app_engine)
        async with tenant_session_scope(sessions, tenant_id=orbit_tenant_id) as session:
            # Warm once then time/count one real hybrid retrieval pass.
            await hybrid_retrieve_with_usage(
                session,
                key_provider,
                router,
                query=f"{COLLIDING_DOC_TITLE} oncology clinic hours",
                top_k=6,
            )
            query_count = 0
            await hybrid_retrieve_with_usage(
                session,
                key_provider,
                router,
                query=f"{COLLIDING_DOC_TITLE} oncology clinic hours",
                top_k=6,
            )
            measured_round_trips = query_count

            # Capture EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) directly against hybrid candidate SQL.
            qvec_literal = (
                "[" + ",".join(f"{x:.6f}" for x in deterministic_embed(["clinic"])[0]) + "]"
            )
            explain_sql = text(
                "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
                "WITH vec AS ("
                "  SELECT c.id, c.document_id, c.chunk_index, c.key_version, c.text_enc, d.title,"
                "         ROW_NUMBER() OVER (ORDER BY c.embedding <=> CAST(:qvec AS vector)) AS r"
                "  FROM app.chunks c "
                "  JOIN app.documents d ON d.tenant_id = c.tenant_id AND d.id = c.document_id "
                "  WHERE c.tenant_id = :tid AND c.quarantined IS FALSE AND c.embedding IS NOT NULL "
                "  ORDER BY c.embedding <=> CAST(:qvec AS vector) LIMIT 18"
                "), fts AS ("
                "  SELECT c.id, c.document_id, c.chunk_index, c.key_version, c.text_enc, d.title,"
                "         ROW_NUMBER() OVER ("
                "           ORDER BY ts_rank_cd(c.tsv, plainto_tsquery('english', :qtxt)) DESC"
                "         ) AS r"
                "  FROM app.chunks c "
                "  JOIN app.documents d ON d.tenant_id = c.tenant_id AND d.id = c.document_id "
                "  WHERE c.tenant_id = :tid AND c.quarantined IS FALSE "
                "        AND c.tsv @@ plainto_tsquery('english', :qtxt) "
                "  ORDER BY ts_rank_cd(c.tsv, plainto_tsquery('english', :qtxt)) DESC LIMIT 18"
                "), combined AS ("
                "  SELECT id, MAX(document_id::text) AS doc_id, MAX(chunk_index) AS chunk_index,"
                "         SUM(1.0 / (60 + r)) AS rrf_score "
                "  FROM (SELECT id, document_id, chunk_index, r FROM vec "
                "        UNION ALL "
                "        SELECT id, document_id, chunk_index, r FROM fts) u "
                "  GROUP BY id"
                ") "
                "SELECT id, doc_id, chunk_index, rrf_score FROM combined "
                "ORDER BY rrf_score DESC LIMIT 6"
            )
            plan_json_raw: Any = (
                await session.execute(
                    explain_sql,
                    {"tid": orbit_tenant_id, "qvec": qvec_literal, "qtxt": "oncology clinic"},
                )
            ).scalar_one()
            plan_list: list[dict[str, Any]] = (
                plan_json_raw if isinstance(plan_json_raw, list) else json.loads(plan_json_raw)
            )
            top = plan_list[0]
            plan_node = top.get("Plan", {})
            exec_ms = float(top.get("Execution Time", 0.0))
            plan_ms = float(top.get("Planning Time", 0.0))
            hit_blocks = int(plan_node.get("Shared Hit Blocks", 0))
            read_blocks = int(plan_node.get("Shared Read Blocks", 0))

            text_plan: Sequence[Any] = (
                (
                    await session.execute(
                        text(
                            "EXPLAIN (ANALYZE, BUFFERS) "
                            "SELECT c.id, c.chunk_index, d.title "
                            "FROM app.chunks c JOIN app.documents d "
                            "ON d.tenant_id = c.tenant_id AND d.id = c.document_id "
                            "WHERE c.tenant_id = :tid AND c.quarantined IS FALSE "
                            "ORDER BY c.embedding <=> CAST(:qvec AS vector) LIMIT 6"
                        ),
                        {"tid": orbit_tenant_id, "qvec": qvec_literal},
                    )
                )
                .scalars()
                .all()
            )
            explain_summary = ExplainSummary(
                label=label,
                execution_ms=round(exec_ms, 3),
                planning_ms=round(plan_ms, 3),
                shared_hit_blocks=hit_blocks,
                shared_read_blocks=read_blocks,
                sql_round_trips=measured_round_trips,
                plan_text="\n".join(str(line) for line in text_plan),
            )

        top_queries: list[dict[str, float | int | str]] = []
        admin_sessions = build_session_factory(admin_engine)
        async with admin_sessions() as a_sess:
            try:
                rows = (
                    await a_sess.execute(
                        text(
                            "SELECT LEFT(query, 120) AS sql_preview, calls, "
                            "       ROUND(mean_exec_time::numeric, 3)::float AS mean_ms, "
                            "       ROUND(total_exec_time::numeric, 3)::float AS total_ms "
                            "FROM pg_stat_statements "
                            "ORDER BY total_exec_time DESC LIMIT 8"
                        )
                    )
                ).all()
                top_queries = [
                    {
                        "query": str(r.sql_preview),
                        "calls": int(r.calls),
                        "mean_ms": float(r.mean_ms),
                        "total_ms": float(r.total_ms),
                    }
                    for r in rows
                ]
            except Exception:
                top_queries = []

        return explain_summary, tuple(top_queries)
    finally:
        event.remove(app_engine.sync_engine, "before_cursor_execute", _count_queries)
        await app_engine.dispose()
        await admin_engine.dispose()


async def capture_cprofile_hotspots(
    *,
    settings: Settings,
    orbit_api_key: str,
    requests_count: int = 32,
) -> tuple[HotspotFrame, ...]:
    """Profile a concurrent in-process /v1/chat burst via cProfile to rank CPU hotspots."""
    app = create_app(
        settings,
        llm_router=LLMRouter(
            providers={"mock": MockLLMProvider(mode="echo")},
            default_provider="mock",
        ),
    )
    hdr = {"Authorization": f"Bearer {orbit_api_key}"}
    prof = cProfile.Profile()
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=StreamingASGITransport(app=app),
            base_url="http://testserver",
        ) as api,
    ):
        # Warm caches, Presidio, and ONNX runtime cleanly prior to profiling.
        await api.post("/v1/chat", headers=hdr, json={"query": "Warmup profile query."})

        sem = asyncio.Semaphore(8)

        async def _one(i: int) -> None:
            async with sem:
                q, _ = _SYNTHETIC_LOAD_DOCS[i % len(_SYNTHETIC_LOAD_DOCS)]
                await api.post(
                    "/v1/chat",
                    headers=hdr,
                    json={"query": f"Details on {q} for patient follow-up.", "model_alias": "fast"},
                )

        prof.enable()
        await asyncio.gather(*(_one(i) for i in range(requests_count)))
        prof.disable()

    stream = io.StringIO()
    stats = pstats.Stats(prof, stream=stream).sort_stats("tottime")
    total_tt = max(stats.total_tt, 1e-9)  # type: ignore[attr-defined]
    raw_stats: dict[Any, Any] = stats.stats  # type: ignore[attr-defined]
    ordered = sorted(raw_stats.items(), key=lambda kv: float(kv[1][2]), reverse=True)
    frames: list[HotspotFrame] = []
    for (filename, lineno, func_name), (_cc, nc, tt, ct, _callers) in ordered[:10]:
        short_file = filename.replace("\\", "/").split("site-packages/")[-1]
        if len(short_file) > 48:
            short_file = "..." + short_file[-45:]
        frames.append(
            HotspotFrame(
                function=f"{short_file}:{lineno}({func_name})",
                ncalls=int(nc),
                tottime_ms=round(float(tt) * 1000.0, 2),
                cumtime_ms=round(float(ct) * 1000.0, 2),
                pct_of_total=round((float(tt) / float(total_tt)) * 100.0, 2),
            )
        )
    return tuple(frames)


async def sample_pg_connections(admin_engine: AsyncEngine) -> tuple[int, int, int]:
    """Return (active_conns, idle_conns, total_conns) from PostgreSQL pg_stat_activity."""
    sessions = build_session_factory(admin_engine)
    async with sessions() as session:
        rows = (
            await session.execute(
                text(
                    "SELECT COALESCE(state, 'other') AS state, COUNT(*)::int AS cnt "
                    "FROM pg_stat_activity WHERE datname = current_database() GROUP BY state"
                )
            )
        ).all()
    active = 0
    idle = 0
    total = 0
    for r in rows:
        cnt = int(r.cnt)
        total += cnt
        if r.state == "active":
            active += cnt
        elif str(r.state).startswith("idle"):
            idle += cnt
    return active, idle, total


async def compute_ledger_cost_per_1k(
    *,
    settings: Settings,
    tenant_ids: Sequence[UUID],
    since_utc: datetime,
) -> tuple[int, int, int]:
    """Rate outbox events across load tenants & compute exact integer cost per 1,000 requests."""
    app_engine = build_runtime_engine(settings)
    platform_engine = build_platform_engine(settings)
    sessions = build_session_factory(app_engine)
    total_requests = 0
    total_micros = 0
    try:
        for tid in tenant_ids:
            async with tenant_session_scope(sessions, tenant_id=tid) as session:
                await rate_pending_usage_events(session)
                ev_rows = (
                    (
                        await session.execute(
                            select(UsageEvent.id).where(
                                UsageEvent.tenant_id == tid,
                                UsageEvent.feature == "chat",
                                UsageEvent.occurred_at >= since_utc,
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                ev_ids = list(ev_rows)
                total_requests += len(ev_ids)
                if ev_ids:
                    ledger_amounts = (
                        (
                            await session.execute(
                                select(CostLedger.amount_micros).where(
                                    CostLedger.tenant_id == tid,
                                    CostLedger.entry_kind == "charge",
                                    CostLedger.usage_event_id.in_(ev_ids),
                                )
                            )
                        )
                        .scalars()
                        .all()
                    )
                    total_micros += sum(int(amt) for amt in ledger_amounts)
    finally:
        await app_engine.dispose()
        await platform_engine.dispose()

    per_1k_micros = 0
    if total_requests > 0:
        per_1k_micros = (total_micros * 1000 + total_requests - 1) // total_requests
    return total_requests, total_micros, per_1k_micros


def bundle_to_dict(bundle: Any) -> dict[str, Any]:
    """Serialize dataclass bundle safely using string/primitive types."""
    return asdict(bundle)


def format_micros_usd(micros: int) -> str:
    """Format integer micro-USD strictly via integer divmod with zero floating-point math."""
    sign = "-" if micros < 0 else ""
    whole, frac = divmod(abs(micros), 1_000_000)
    return f"{sign}${whole}.{frac:06d}"


def monotonic_elapsed(start: float) -> float:
    """Return rounded monotonic seconds elapsed."""
    return round(max(0.0, time.perf_counter() - start), 2)
