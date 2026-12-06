"""Hypothesis stateful property prover verifying randomized multi-tenant operations."""

import asyncio
import time
from typing import Any, Literal
from uuid import UUID

from hypothesis import HealthCheck, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, rule
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from aegis.core.config import Settings
from aegis.core.crypto import build_key_provider
from aegis.core.tenancy import tenant_session_scope
from aegis.db.engine import build_runtime_engine, build_session_factory
from aegis.db.models import Document
from aegis.db.repositories import DocumentRepository
from tools.prover.report import ProverCheckResult
from tools.seed.seed_tenants import SeededEnvironment

_EXCLUDED_CATEGORIES: tuple[Literal["Cs"], ...] = ("Cs",)
_SAFE_TEXT = st.text(
    alphabet=st.characters(
        exclude_categories=_EXCLUDED_CATEGORIES,
        exclude_characters="\x00",
    ),
    min_size=3,
    max_size=120,
)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


class _IsolationStateMachine(RuleBasedStateMachine):
    """Randomized interleaving of Orbit & Vertex creates/reads/deletes vs an oracle."""

    def __init__(
        self,
        *,
        loop: asyncio.AbstractEventLoop,
        app_sessions: async_sessionmaker[AsyncSession],
        app_settings: Settings,
        orbit_id: UUID,
        vertex_id: UUID,
        orbit_user_id: UUID,
        vertex_user_id: UUID,
    ) -> None:
        super().__init__()
        self._loop = loop
        self._app_sessions = app_sessions
        self._key_provider = build_key_provider(app_settings)
        self._tenants: dict[str, tuple[UUID, UUID]] = {
            "orbit": (orbit_id, orbit_user_id),
            "vertex": (vertex_id, vertex_user_id),
        }
        self._oracle: dict[str, dict[UUID, str]] = {"orbit": {}, "vertex": {}}

    @initialize()
    def init_oracle(self) -> None:
        self._oracle = {"orbit": {}, "vertex": {}}

    def _run(self, coro: Any) -> Any:
        return self._loop.run_until_complete(coro)

    @rule(
        slug=st.sampled_from(["orbit", "vertex"]),
        title=_SAFE_TEXT,
        content=_SAFE_TEXT,
    )
    def create_doc(self, slug: str, title: str, content: str) -> None:
        tenant_id, user_id = self._tenants[slug]
        normalized = title.strip() or "Untitled"

        async def _op() -> Document:
            async with tenant_session_scope(self._app_sessions, tenant_id=tenant_id) as sess:
                doc, _ = await DocumentRepository.create_document(
                    sess,
                    self._key_provider,
                    created_by_user_id=user_id,
                    title=normalized,
                    content=content,
                )
                _require(
                    content.encode("utf-8") not in doc.content_enc,
                    "Plaintext leaked inside encrypted document column.",
                )
                return doc

        created = self._run(_op())
        self._oracle[slug][created.id] = content

    @rule(slug=st.sampled_from(["orbit", "vertex"]))
    def check_listing_and_cross_read(self, slug: str) -> None:
        tenant_id, _ = self._tenants[slug]
        other_slug = "vertex" if slug == "orbit" else "orbit"
        own_expected = self._oracle[slug]
        foreign_ids = set(self._oracle[other_slug].keys())

        async def _op() -> None:
            async with tenant_session_scope(self._app_sessions, tenant_id=tenant_id) as sess:
                docs = await DocumentRepository.list_documents(sess, limit=200)
                returned_ids = {doc.id for doc in docs}
                _require(
                    own_expected.keys() <= returned_ids,
                    "Own stateful document missing from listing.",
                )
                _require(
                    not (foreign_ids & returned_ids),
                    "Foreign stateful doc appeared in list!",
                )

                for doc_id, expected_content in list(own_expected.items())[:3]:
                    loaded = await DocumentRepository.get_document_with_chunks(
                        sess,
                        self._key_provider,
                        doc_id,
                    )
                    _require(loaded is not None, "Own document failed to load.")
                    if loaded is not None:
                        _, plaintext, _ = loaded
                        _require(
                            plaintext == expected_content,
                            "Decrypted document body differed from oracle.",
                        )

                for foreign_id in list(foreign_ids)[:3]:
                    leak = await DocumentRepository.get_document_with_chunks(
                        sess,
                        self._key_provider,
                        foreign_id,
                    )
                    _require(leak is None, "Foreign stateful doc leaked on direct lookup!")

        self._run(_op())

    @rule(slug=st.sampled_from(["orbit", "vertex"]))
    def delete_random_own_doc(self, slug: str) -> None:
        if not self._oracle[slug]:
            return
        target_id = next(iter(self._oracle[slug]))
        tenant_id, _ = self._tenants[slug]

        async def _op() -> bool:
            async with tenant_session_scope(self._app_sessions, tenant_id=tenant_id) as sess:
                return await DocumentRepository.delete_document(sess, target_id)

        deleted = self._run(_op())
        _require(deleted is True, "Expected own document deletion to succeed.")
        self._oracle[slug].pop(target_id, None)

    @invariant()
    def oracle_tenants_disjoint(self) -> None:
        _require(
            not (self._oracle["orbit"].keys() & self._oracle["vertex"].keys()),
            "Document IDs overlapped between Orbit and Vertex.",
        )

    def teardown(self) -> None:
        async def _cleanup() -> None:
            for slug, docs_map in self._oracle.items():
                if not docs_map:
                    continue
                tenant_id, _ = self._tenants[slug]
                async with tenant_session_scope(self._app_sessions, tenant_id=tenant_id) as sess:
                    await sess.execute(
                        delete(Document).where(Document.id.in_(list(docs_map.keys())))
                    )

        self._run(_cleanup())


def _run_stateful_sync(
    *,
    app_settings: Settings,
    env_data: SeededEnvironment,
    max_examples: int,
    stateful_step_count: int,
) -> None:
    loop = asyncio.new_event_loop()
    app_engine: AsyncEngine | None = None
    try:
        asyncio.set_event_loop(loop)
        app_engine = build_runtime_engine(app_settings)
        app_sessions = build_session_factory(app_engine)

        class BoundMachine(_IsolationStateMachine):
            def __init__(self) -> None:
                super().__init__(
                    loop=loop,
                    app_sessions=app_sessions,
                    app_settings=app_settings,
                    orbit_id=env_data.orbit.tenant_id,
                    vertex_id=env_data.vertex.tenant_id,
                    orbit_user_id=env_data.orbit.analyst_user_id,
                    vertex_user_id=env_data.vertex.analyst_user_id,
                )

        run_settings = settings(
            max_examples=max_examples,
            stateful_step_count=stateful_step_count,
            deadline=None,
            suppress_health_check=[HealthCheck.too_slow],
        )
        BoundMachine.TestCase.settings = run_settings
        test_case = BoundMachine.TestCase()
        test_case.setUp()
        try:
            test_case.runTest()
        finally:
            test_case.tearDown()
    finally:
        if app_engine is not None:
            loop.run_until_complete(app_engine.dispose())
        loop.close()


async def run_hypothesis_stateful_prover(
    *,
    app_settings: Settings,
    env_data: SeededEnvironment,
    max_examples: int = 15,
    stateful_step_count: int = 8,
) -> ProverCheckResult:
    """Execute randomized Hypothesis state-machine operations across Orbit and Vertex."""
    start = time.perf_counter()
    try:
        await asyncio.to_thread(
            _run_stateful_sync,
            app_settings=app_settings,
            env_data=env_data,
            max_examples=max_examples,
            stateful_step_count=stateful_step_count,
        )
        elapsed = (time.perf_counter() - start) * 1000.0
        return ProverCheckResult(
            vector_id="HYPOTHESIS_STATEFUL",
            layer="L2 / L3 / L6",
            title="Hypothesis stateful multi-tenant property machine",
            passed=True,
            detail=(
                f"Verified {max_examples} randomized traces x {stateful_step_count} steps "
                "against strict per-tenant oracle."
            ),
            duration_ms=elapsed,
        )
    except Exception as exc:
        elapsed = (time.perf_counter() - start) * 1000.0
        return ProverCheckResult(
            vector_id="HYPOTHESIS_STATEFUL",
            layer="L2 / L3 / L6",
            title="Hypothesis stateful multi-tenant property machine",
            passed=False,
            detail=f"{type(exc).__name__}: {exc}",
            duration_ms=elapsed,
        )
