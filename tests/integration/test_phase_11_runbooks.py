"""Integration tests following every Phase 11 operational runbook against real containers."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from alembic import command
from alembic.config import Config
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer
from tools.check_migrations import lint_migrations
from tools.export_openapi import check_openapi_file
from tools.seed.demo import run_demo_bootstrap
from tools.seed.seed_tenants import seed_colliding_tenants

from aegis.audit.service import verify_audit_platform
from aegis.core.api_keys import generate_api_key
from aegis.core.config import Settings
from aegis.core.crypto import DecryptionError, build_key_provider
from aegis.core.errors import ErrorCode
from aegis.core.rbac import Role, permissions_for_role
from aegis.core.tenancy import tenant_session_scope
from aegis.db.engine import (
    build_async_engine,
    build_platform_engine,
    build_runtime_engine,
    build_session_factory,
)
from aegis.db.models import User
from aegis.db.repositories import (
    ApiKeyRepository,
    CanaryRepository,
    DocumentRepository,
    TenantKeyRepository,
)
from aegis.llm.mock import MockLLMProvider
from aegis.llm.router import LLMRouter
from aegis.llm.types import LLMChunk, LLMRequest, LLMResponse, ProviderCapabilities
from aegis.main import create_app

_REPO_ROOT = Path(__file__).resolve().parents[2]


class _ControlledMockProvider:
    """Deterministic provider supporting both normal RAG responses and forced canary injection."""

    name = "mock"
    capabilities: ProviderCapabilities = ProviderCapabilities(
        streaming=True,
        embeddings=True,
        max_context_tokens=16384,
        cost_tier="low",
    )

    def __init__(self) -> None:
        self._inner = MockLLMProvider(mode="echo")
        self.forced_reply: str | None = None

    def count_tokens(self, text_val: str) -> int:
        return self._inner.count_tokens(text_val)

    async def complete(self, req: LLMRequest) -> LLMResponse:
        if self.forced_reply is not None:
            return LLMResponse(
                text=self.forced_reply,
                tokens_in=40,
                tokens_out=20,
                tokens_cached=0,
                provider_request_id="mock_forced_runbook",
                estimated=False,
                provider=self.name,
                model=f"mock-{req.model_alias}",
            )
        return await self._inner.complete(req)

    async def stream(self, req: LLMRequest) -> AsyncGenerator[LLMChunk, None]:
        if self.forced_reply is not None:
            words = self.forced_reply.split(" ")
            for idx, word in enumerate(words):
                suffix = " " if idx < len(words) - 1 else ""
                is_last = idx == len(words) - 1
                yield LLMChunk(
                    delta=word + suffix,
                    done=is_last,
                    tokens_in=40 if is_last else 0,
                    tokens_out=len(words) if is_last else 0,
                    provider=self.name,
                    model=f"mock-{req.model_alias}",
                )
            return
        async for chunk in self._inner.stream(req):
            yield chunk

    async def embed(self, texts: list[str]) -> list[list[float]]:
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
async def test_phase_11_all_five_runbooks_and_demo_bootstrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise Deploy, Rollback, Key-Rotation, Tenant-Lifecycle, Canary-IR, and make demo."""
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
        platform_engine = build_platform_engine(settings)
        app_sessions = build_session_factory(app_engine)
        platform_sessions = build_session_factory(platform_engine)
        key_provider = build_key_provider(settings)

        try:
            seeded = await seed_colliding_tenants(
                admin_engine=admin_engine,
                app_engine=app_engine,
                settings=settings,
            )
            orbit = seeded.orbit
            vertex = seeded.vertex
            platform_hdr = {"X-API-Key": seeded.platform_admin_api_key}
            orbit_analyst_hdr = {"Authorization": f"Bearer {orbit.analyst_api_key}"}
            vertex_analyst_hdr = {"Authorization": f"Bearer {vertex.analyst_api_key}"}
            vertex_admin_hdr = {"Authorization": f"Bearer {vertex.admin_api_key}"}

            provider = _ControlledMockProvider()
            router = LLMRouter(providers={"mock": provider}, default_provider="mock")
            app = create_app(settings, llm_router=router)

            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="http://testserver",
                ) as api,
            ):
                # --- Runbooks 1 & 2: Deploy & Rollback readiness, OpenAPI, RLS & Audit ---
                health_resp = await api.get("/v1/healthz")
                ready_resp = await api.get("/v1/readyz")
                assert health_resp.status_code == 200
                assert health_resp.json() == {"status": "ok"}
                assert ready_resp.status_code == 200
                assert ready_resp.json() == {
                    "status": "ready",
                    "checks": {"postgres": "ok", "redis": "ok"},
                }
                openapi_ok, openapi_msg = check_openapi_file(
                    _REPO_ROOT / "docs" / "api" / "openapi.json"
                )
                assert openapi_ok, openapi_msg
                mig_report = lint_migrations(
                    _REPO_ROOT / "apps" / "api" / "aegis" / "db" / "migrations" / "versions"
                )
                assert mig_report.ok, mig_report.errors

                # --- Runbook 3: Zero-Downtime DEK Key Rotation ---
                doc_v1_bytes = (
                    b"Orbit Oncology Care Guidelines 2026: Patients scheduled for outpatient "
                    b"infusion therapy require baseline vital signs documented twenty minutes "
                    b"before treatment. Clinical topic orbitrotationv1alpha."
                )
                doc_v1_resp = await api.post(
                    "/v1/documents",
                    headers=orbit_analyst_hdr,
                    files={"file": ("dek_v1.txt", doc_v1_bytes, "text/plain")},
                    data={"title": "Pre-Rotation Doc v1"},
                )
                assert doc_v1_resp.status_code == 202, doc_v1_resp.text
                assert doc_v1_resp.json()["status"] == "ready"
                doc_v1_id = doc_v1_resp.json()["id"]

                rot_resp = await api.post(
                    f"/v1/platform/tenants/{orbit.tenant_id}/keys/rotate",
                    headers={**platform_hdr, "Idempotency-Key": "runbook-rotate-orbit-v2"},
                )
                assert rot_resp.status_code == 200, rot_resp.text
                rot_data = rot_resp.json()
                assert rot_data["key_version"] >= 2
                assert rot_data["status"] == "active"

                # Idempotent replay returns exact same key_version without double-rotating.
                rot_replay = await api.post(
                    f"/v1/platform/tenants/{orbit.tenant_id}/keys/rotate",
                    headers={**platform_hdr, "Idempotency-Key": "runbook-rotate-orbit-v2"},
                )
                assert rot_replay.status_code == 200
                assert rot_replay.headers.get("X-Idempotency-Replayed") == "true"
                assert rot_replay.json()["key_version"] == rot_data["key_version"]

                doc_v2_bytes = (
                    b"Orbit Hematology Care Guidelines 2026: Patients scheduled for follow-up "
                    b"blood draw receive hydration counseling thirty minutes before discharge. "
                    b"Clinical topic orbitrotationv2beta."
                )
                doc_v2_resp = await api.post(
                    "/v1/documents",
                    headers=orbit_analyst_hdr,
                    files={"file": ("dek_v2.txt", doc_v2_bytes, "text/plain")},
                    data={"title": "Post-Rotation Doc v2"},
                )
                assert doc_v2_resp.status_code == 202, doc_v2_resp.text
                assert doc_v2_resp.json()["status"] == "ready"
                doc_v2_id = doc_v2_resp.json()["id"]

                # Both pre-rotation (v1) and post-rotation (>=v2) documents decrypt and search.
                get_v1 = await api.get(f"/v1/documents/{doc_v1_id}", headers=orbit_analyst_hdr)
                get_v2 = await api.get(f"/v1/documents/{doc_v2_id}", headers=orbit_analyst_hdr)
                assert get_v1.status_code == 200 and get_v1.json()["key_version"] == 1
                assert "orbitrotationv1alpha" in get_v1.text
                assert (
                    get_v2.status_code == 200
                    and get_v2.json()["key_version"] >= rot_data["key_version"]
                )
                assert "orbitrotationv2beta" in get_v2.text

                search_v1 = await api.post(
                    "/v1/search",
                    headers=orbit_analyst_hdr,
                    json={"query": "orbitrotationv1alpha", "top_k": 10},
                )
                assert search_v1.status_code == 200
                assert any(r["document_id"] == doc_v1_id for r in search_v1.json()["results"])
                assert "orbitrotationv1alpha" in search_v1.text

                search_v2 = await api.post(
                    "/v1/search",
                    headers=orbit_analyst_hdr,
                    json={"query": "orbitrotationv2beta", "top_k": 10},
                )
                assert search_v2.status_code == 200
                assert any(r["document_id"] == doc_v2_id for r in search_v2.json()["results"])
                assert "orbitrotationv2beta" in search_v2.text

                # --- Runbook 4: Tenant Lifecycle Onboarding -> Crypto-Shredding Offboard ---
                prov_resp = await api.post(
                    "/v1/platform/tenants",
                    headers={**platform_hdr, "Idempotency-Key": "runbook-onboard-acme"},
                    json={"slug": "acme-lifecycle", "name": "Acme Lifecycle", "plan": "enterprise"},
                )
                assert prov_resp.status_code == 201, prov_resp.text
                acme_id = UUID(prov_resp.json()["id"])

                acme_plain, acme_prefix, acme_hash = generate_api_key(
                    settings.api_key_pepper.get_secret_value()
                )
                async with tenant_session_scope(app_sessions, tenant_id=acme_id) as sess:
                    acme_user = User(
                        tenant_id=acme_id,
                        idp_subject="acme-lifecycle-admin",
                        email="admin@acme-lifecycle.example",
                        display_name="Acme Admin",
                        role=Role.TENANT_ADMIN.value,
                        status="active",
                    )
                    sess.add(acme_user)
                    await sess.flush()
                    await ApiKeyRepository.create_key(
                        sess,
                        created_by_user_id=acme_user.id,
                        name="acme-lifecycle-key",
                        prefix=acme_prefix,
                        secret_hash=acme_hash,
                        role=Role.TENANT_ADMIN.value,
                        scopes=sorted(p.value for p in permissions_for_role(Role.TENANT_ADMIN)),
                        expires_at=None,
                    )
                    await DocumentRepository.create_document(
                        sess,
                        key_provider,
                        created_by_user_id=acme_user.id,
                        title="Acme Transient Secret",
                        content="ACME_CRYPTO_SHRED_PROOF_STRING",
                    )

                acme_hdr = {"Authorization": f"Bearer {acme_plain}"}
                acme_me = await api.get("/v1/me", headers=acme_hdr)
                assert acme_me.status_code == 200

                offboard_resp = await api.delete(
                    f"/v1/platform/tenants/{acme_id}",
                    headers=platform_hdr,
                )
                assert offboard_resp.status_code == 200, offboard_resp.text
                assert offboard_resp.json()["status"] == "offboarded"
                assert offboard_resp.json()["shredded_keys"] >= 1

                # Immediate fail-closed auth rejection & cryptographic DEK unwrapping failure.
                rejected_me = await api.get("/v1/me", headers=acme_hdr)
                assert rejected_me.status_code in {401, 403}
                async with tenant_session_scope(app_sessions, tenant_id=acme_id) as sess:
                    with pytest.raises(DecryptionError):
                        await TenantKeyRepository.get_dek_for_version(sess, key_provider, 1)

                # --- Runbook 5: Canary Incident Response ---
                async with tenant_session_scope(app_sessions, tenant_id=orbit.tenant_id) as sess:
                    orbit_canary = await CanaryRepository.get_or_create_prompt_canary(
                        sess, key_provider
                    )

                pre_alerts = app.state.aegis.guardrail_engine.critical_alert_count
                provider.forced_reply = f"normal words before leaked={orbit_canary} trailing words"
                async with api.stream(
                    "POST",
                    "/v1/chat",
                    headers=vertex_analyst_hdr,
                    json={"query": "Canary incident verification test", "stream": True},
                ) as sse_resp:
                    assert sse_resp.status_code == 200
                    sse_body = (await sse_resp.aread()).decode("utf-8")

                assert orbit_canary not in sse_body
                sse_events = _parse_sse(sse_body)
                assert any(
                    ev == "error"
                    and payload.get("code") == ErrorCode.GUARDRAIL_BLOCKED
                    and "l5.foreign_canary_leak" in payload.get("reason_codes", [])
                    for ev, payload in sse_events
                )
                assert app.state.aegis.guardrail_engine.critical_alert_count > pre_alerts

                # Verify /v1/audit records, cryptographic audit chain, and key rotation containment.
                audit_resp = await api.get("/v1/audit?limit=25", headers=vertex_admin_hdr)
                assert audit_resp.status_code == 200
                assert orbit_canary not in audit_resp.text
                audit_report = await verify_audit_platform(
                    app_sessions=app_sessions,
                    platform_sessions=platform_sessions,
                )
                assert audit_report.valid is True, audit_report.anchor_mismatches

                contain_rot = await api.post(
                    f"/v1/platform/tenants/{vertex.tenant_id}/keys/rotate",
                    headers={**platform_hdr, "Idempotency-Key": "runbook-ir-rotate-vertex"},
                )
                assert contain_rot.status_code == 200

                # --- End-to-End Demo Bootstrap against Live Postgres + App ---
                provider.forced_reply = None
                real_client_cls = httpx.AsyncClient

                class _CompositeTransport(httpx.AsyncBaseTransport):
                    def __init__(self) -> None:
                        self._asgi = httpx.ASGITransport(app=app)

                    async def handle_async_request(
                        self,
                        request: httpx.Request,
                    ) -> httpx.Response:
                        if request.url.host == "grafana.local":
                            return httpx.Response(200, json={"database": "ok"})
                        return await self._asgi.handle_async_request(request)

                transport = _CompositeTransport()

                class _RoutedDemoClient:
                    def __init__(self, **kwargs: Any) -> None:
                        self._inner = real_client_cls(
                            transport=transport,
                            base_url=str(kwargs.get("base_url") or ""),
                        )

                    async def __aenter__(self) -> httpx.AsyncClient:
                        return await self._inner.__aenter__()

                    async def __aexit__(self, *args: Any) -> None:
                        await self._inner.__aexit__(*args)

                monkeypatch.setattr("tools.seed.demo.httpx.AsyncClient", _RoutedDemoClient)
                demo_summary = await run_demo_bootstrap(
                    settings=settings,
                    base_url="http://testserver",
                    grafana_url="http://grafana.local",
                    days=30,
                )
                assert demo_summary.orbit_chats_ok == 3
                assert demo_summary.vertex_chats_ok == 2
                assert demo_summary.blocked_guardrail_probes == 1
                assert demo_summary.usage_events_seeded > 0
                assert demo_summary.usage_events_rated > 0
                assert len(demo_summary.closed_periods) >= 1
                assert demo_summary.grafana_ready is True
        finally:
            await platform_engine.dispose()
            await app_engine.dispose()
            await admin_engine.dispose()
