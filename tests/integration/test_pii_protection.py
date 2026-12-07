"""Integration tests verifying Phase 04 PII vault, RBAC reveal, audit, and refusal."""

import asyncio
import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import select, text
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer
from tools.seed.seed_tenants import seed_colliding_tenants

from aegis.core.config import Settings
from aegis.core.errors import ErrorCode
from aegis.core.tenancy import tenant_session_scope
from aegis.db.engine import build_async_engine, build_runtime_engine, build_session_factory
from aegis.db.models import AuditLog, PiiVault
from aegis.llm.mock import MockLLMProvider
from aegis.llm.router import LLMRouter
from aegis.llm.types import LLMChunk, LLMRequest, LLMResponse, ProviderCapabilities
from aegis.main import create_app
from aegis.privacy.checksums import verhoeff_check_digit
from aegis.privacy.service import PiiEngine
from worker.tasks import _purge_expired_pii_vault_async


class _RecordingMockProvider:
    """Test double recording every raw byte passed into embed(), complete(), and stream()."""

    name = "mock"
    capabilities: ProviderCapabilities = ProviderCapabilities(
        streaming=True,
        embeddings=True,
        max_context_tokens=16384,
        cost_tier="low",
    )

    def __init__(self) -> None:
        self._inner = MockLLMProvider(mode="echo")
        self.recorded_completion_bytes: list[bytes] = []
        self.recorded_stream_bytes: list[bytes] = []
        self.recorded_embedding_bytes: list[bytes] = []

    def count_tokens(self, text: str) -> int:
        return self._inner.count_tokens(text)

    async def complete(self, req: LLMRequest) -> LLMResponse:
        wire = (
            req.system_prompt + "\n" + "\n".join(f"{m.role}:{m.content}" for m in req.messages)
        ).encode("utf-8")
        self.recorded_completion_bytes.append(wire)
        return await self._inner.complete(req)

    async def stream(self, req: LLMRequest) -> AsyncGenerator[LLMChunk, None]:
        wire = (
            req.system_prompt + "\n" + "\n".join(f"{m.role}:{m.content}" for m in req.messages)
        ).encode("utf-8")
        self.recorded_stream_bytes.append(wire)
        async for chunk in self._inner.stream(req):
            yield chunk

    async def embed(self, texts: list[str]) -> list[list[float]]:
        for item in texts:
            self.recorded_embedding_bytes.append(item.encode("utf-8"))
        return await self._inner.embed(texts)


def _parse_sse(body: str) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    for block in body.strip().split("\n\n"):
        if not block.strip():
            continue
        event_name = "message"
        data_raw = "{}"
        for line in block.splitlines():
            if line.startswith("event:"):
                event_name = line[6:].strip()
            elif line.startswith("data:"):
                data_raw = line[5:].strip()
        events.append((event_name, json.loads(data_raw)))
    return events


@pytest.mark.integration
async def test_phase_04_pii_vault_rbac_reveal_audit_failclosed_and_ttl_purge() -> None:
    """Verify end-to-end PII vault, zero leak to provider, RBAC reveal audit, fail-closed, TTL."""
    with (
        PostgresContainer("pgvector/pgvector:pg16", driver="asyncpg") as pg,
        RedisContainer("redis:7-alpine") as redis_box,
    ):
        database_url = pg.get_connection_url()
        redis_host = redis_box.get_container_host_ip()
        redis_port = redis_box.get_exposed_port(redis_box.port)
        redis_url = f"redis://{redis_host}:{redis_port}/0"

        alembic_cfg = Config("alembic.ini")
        alembic_cfg.set_main_option("sqlalchemy.url", database_url)
        await asyncio.to_thread(command.upgrade, alembic_cfg, "head")

        settings = Settings(
            env="ci",
            database_url=database_url,
            redis_url=redis_url,
            celery_task_always_eager=True,
        )

        admin_engine = build_async_engine(settings)
        app_engine = build_runtime_engine(settings)
        try:
            seeded = await seed_colliding_tenants(
                admin_engine=admin_engine,
                app_engine=app_engine,
                settings=settings,
            )
        finally:
            await app_engine.dispose()
            await admin_engine.dispose()

        orbit = seeded.orbit
        vertex = seeded.vertex
        orbit_analyst_hdr = {"Authorization": f"Bearer {orbit.analyst_api_key}"}
        orbit_admin_hdr = {"Authorization": f"Bearer {orbit.admin_api_key}"}
        vertex_admin_hdr = {"Authorization": f"Bearer {vertex.admin_api_key}"}

        aadhaar = "23456789012" + verhoeff_check_digit("23456789012")
        email = "rahul.kulkarni@orbithealth.in"
        pan = "ABCDE1234F"
        upi = "rahul.pay@okicici"
        mobile = "+91-9876543210"
        all_secrets = (aadhaar, email, pan, upi, "9876543210")

        recorder = _RecordingMockProvider()
        router = LLMRouter(providers={"mock": recorder}, default_provider="mock")
        app = create_app(settings, llm_router=router)

        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as api,
        ):
            # 1. Multipart upload carrying PII in BOTH filename/title and document content.
            doc_bytes = (
                f"Patient Aadhaar {aadhaar}, PAN {pan}, UPI {upi}, phone {mobile}.\n"
                f"Clinical contact email {email} onboarded cleanly."
            ).encode()
            up_resp = await api.post(
                "/v1/documents",
                headers=orbit_analyst_hdr,
                files={"file": (f"{email}_kyc.txt", doc_bytes, "text/plain")},
                data={"title": f"KYC for {pan}"},
            )
            assert up_resp.status_code == 202, up_resp.text
            doc_id = up_resp.json()["id"]
            assert email not in up_resp.json()["title"]
            assert email not in (up_resp.json()["filename"] or "")
            assert pan not in up_resp.json()["title"]

            # Analyst without pii:reveal reads document and receives masked tokens.
            doc_analyst = await api.get(f"/v1/documents/{doc_id}", headers=orbit_analyst_hdr)
            assert doc_analyst.status_code == 200
            for s in all_secrets:
                assert s not in doc_analyst.text

            # 2. Analyst chat with seeded PII -> provider sees ONLY tokens, caller sees tokens.
            prompt_text = f"Check KYC Aadhaar {aadhaar} PAN {pan} UPI {upi} email {email}."
            analyst_chat = await api.post(
                "/v1/chat",
                headers=orbit_analyst_hdr,
                json={"query": prompt_text, "stream": False},
            )
            assert analyst_chat.status_code == 200, analyst_chat.text
            chat_json = analyst_chat.json()
            conv_id = UUID(chat_json["conversation_id"])
            assert "<AADHAAR_" in chat_json["answer"]
            assert "<EMAIL_" in chat_json["answer"]
            for s in all_secrets:
                assert s not in chat_json["answer"]

            # 3. Tenant admin (pii:reveal) in SAME conversation sees real values (SSE + JSON).
            async with api.stream(
                "POST",
                "/v1/chat",
                headers=orbit_admin_hdr,
                json={
                    "conversation_id": str(conv_id),
                    "query": f"Follow up on {email} and {aadhaar}.",
                    "stream": True,
                },
            ) as sse_resp:
                assert sse_resp.status_code == 200
                sse_body = (await sse_resp.aread()).decode("utf-8")
            events = _parse_sse(sse_body)
            assert events[-1][0] == "done"
            done_answer = str(events[-1][1]["answer"])
            assert email in done_answer
            assert aadhaar in done_answer
            streamed_tokens = "".join(
                str(ev[1].get("delta", "")) for ev in events if ev[0] == "token"
            )
            assert email in streamed_tokens
            assert aadhaar in streamed_tokens

            # Verify Analyst vs Admin GET /v1/conversations/{id}/messages + cross-tenant 404.
            msgs_analyst = await api.get(
                f"/v1/conversations/{conv_id}/messages",
                headers=orbit_analyst_hdr,
            )
            assert msgs_analyst.status_code == 200
            for s in all_secrets:
                assert s not in msgs_analyst.text

            msgs_admin = await api.get(
                f"/v1/conversations/{conv_id}/messages",
                headers=orbit_admin_hdr,
            )
            assert msgs_admin.status_code == 200
            assert email in msgs_admin.text
            assert aadhaar in msgs_admin.text

            msgs_vertex_admin = await api.get(
                f"/v1/conversations/{conv_id}/messages",
                headers=vertex_admin_hdr,
            )
            assert msgs_vertex_admin.status_code == 404

            # Verify ZERO raw PII ever reached RecordingMockProvider (embed, complete, OR stream).
            all_provider_bytes = b"\n".join(
                recorder.recorded_embedding_bytes
                + recorder.recorded_completion_bytes
                + recorder.recorded_stream_bytes
            ).decode("utf-8", errors="ignore")
            for s in all_secrets:
                assert s not in all_provider_bytes, f"Provider received raw secret {s!r}"

            # 4. Format-preserving surrogate mode returns realistic synthetic shapes to analyst.
            fp_resp = await api.post(
                "/v1/chat",
                headers=orbit_analyst_hdr,
                json={
                    "query": f"Send surrogate note to {email}.",
                    "stream": False,
                    "format_preserving_pii": True,
                },
            )
            assert fp_resp.status_code == 200
            fp_ans = fp_resp.json()["answer"]
            assert email not in fp_ans
            assert "@redacted.invalid" in fp_ans

            # 5. Killing PII engine mid-request causes fail-closed 503 refusal, 0 provider calls.
            class _BrokenAnalyzer:
                def analyze(self, **kwargs: Any) -> list[Any]:
                    raise RuntimeError("Simulated mid-request PII engine outage")

            app.state.aegis.pii_engine = PiiEngine(
                analyzer=_BrokenAnalyzer(),  # type: ignore[arg-type]
            )
            before_calls = (
                len(recorder.recorded_completion_bytes)
                + len(recorder.recorded_stream_bytes)
                + len(recorder.recorded_embedding_bytes)
            )
            refused = await api.post(
                "/v1/chat",
                headers=orbit_admin_hdr,
                json={"query": f"Must refuse {email}", "stream": False},
            )
            assert refused.status_code == 503
            assert refused.json()["code"] == ErrorCode.DEPENDENCY_UNAVAILABLE
            after_calls = (
                len(recorder.recorded_completion_bytes)
                + len(recorder.recorded_stream_bytes)
                + len(recorder.recorded_embedding_bytes)
            )
            assert after_calls == before_calls

        # 6. Verify audit_log hash chain + pii_vault TTL expiry purge under FORCE RLS.
        runtime_engine = build_runtime_engine(settings)
        runtime_factory = build_session_factory(runtime_engine)
        try:
            async with tenant_session_scope(runtime_factory, tenant_id=orbit.tenant_id) as session:
                events_rows = (
                    (await session.execute(select(AuditLog).order_by(AuditLog.seq.asc())))
                    .scalars()
                    .all()
                )
                assert any(row.action == "pii.reveal" for row in events_rows)
                for idx, row in enumerate(events_rows):
                    assert row.seq == idx + 1
                    if idx > 0:
                        assert row.prev_hash == events_rows[idx - 1].hash

                vault_rows = (await session.execute(select(PiiVault))).scalars().all()
                assert len(vault_rows) >= 2
                target_expired_id = vault_rows[0].id
                past_ts = datetime.now(UTC) - timedelta(hours=2)
                await session.execute(
                    text("UPDATE app.pii_vault SET expires_at = :exp WHERE id = :vid"),
                    {"exp": past_ts, "vid": target_expired_id},
                )

            # Vertex cannot see Orbit's audit log or vault entries.
            async with tenant_session_scope(runtime_factory, tenant_id=vertex.tenant_id) as v_sess:
                assert (await v_sess.execute(select(PiiVault))).scalars().all() == []
                assert (await v_sess.execute(select(AuditLog))).scalars().all() == []

            # Run Celery purge task directly under settings and confirm expired row deleted.
            purged = await _purge_expired_pii_vault_async(
                tenant_id=str(orbit.tenant_id),
                settings=settings,
            )
            assert purged == 1
        finally:
            await runtime_engine.dispose()
