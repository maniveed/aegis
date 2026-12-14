"""Unit tests for Phase 08 rate limits, WFQ/bulkheads, security headers, idempotency, & audit."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from redis.exceptions import ConnectionError as RedisConnectionError

from aegis.audit.chain import (
    GENESIS_PREV_HASH,
    compute_audit_entry_hash,
    compute_audit_payload_hash,
    verify_audit_rows,
)
from aegis.audit.merkle import TenantChainHead, build_merkle_root, verify_anchor_snapshot
from aegis.audit.worm import LocalWormAnchorStore, S3ObjectLockWormStore
from aegis.core.auth import ApiKeyAuthCache, Principal, _CachedApiKey
from aegis.core.errors import AegisError, ErrorCode, register_exception_handlers
from aegis.core.idempotency import compute_request_hash, extract_idempotency_key
from aegis.core.jwks import JwkCache
from aegis.core.metrics import MetricsRegistry
from aegis.core.rate_limit import RateLimiter
from aegis.core.rbac import Role, permissions_for_role
from aegis.core.security import SecurityHardeningMiddleware, validate_json_depth
from aegis.db.models import AuditLog
from aegis.llm.fair_queue import BulkheadPool, WeightedFairScheduler


async def test_rate_limiter_fallback_on_redis_outage_and_multi_dimension_limits() -> None:
    """RateLimiter engages local fallback on RedisError and enforces tenant/user/key buckets."""

    class _FailingRedis:
        def register_script(self, script: str) -> Any:
            _ = script

            async def _boom(**kwargs: Any) -> Any:
                _ = kwargs
                raise RedisConnectionError("redis paused")

            return _boom

    metrics = MetricsRegistry()
    limiter = RateLimiter(
        redis=_FailingRedis(),  # type: ignore[arg-type]
        enabled=True,
        burst_multiplier=1.0,
        local_fallback_factor=0.5,
        metrics=metrics,
    )
    tid = uuid4()
    uid = uuid4()
    kid = uuid4()
    specs = limiter.build_specs(
        tenant_id=tid,
        user_id=uid,
        api_key_id=kid,
        tenant_rpm=4,
        user_rpm=4,
        api_key_rpm=4,
        tenant_tpm=1000,
        user_tpm=1000,
        api_key_tpm=1000,
        estimated_tokens=10,
    )
    d1 = await limiter.enforce(tenant_id=tid, specs=specs)
    d2 = await limiter.enforce(tenant_id=tid, specs=specs)
    assert d1.allowed and d1.using_fallback
    assert d2.allowed and d2.using_fallback
    assert metrics.limiter_fallback_active._value.get() == 1.0

    # With fallback_factor=0.5 on rpm=4 burst=1.0, capacity=2 -> 3rd request hits 429 RATE_LIMITED.
    with pytest.raises(AegisError) as exc_info:
        await limiter.enforce(tenant_id=tid, specs=specs)
    assert exc_info.value.status_code == 429
    assert exc_info.value.code == ErrorCode.RATE_LIMITED
    assert exc_info.value.headers is not None
    assert "Retry-After" in exc_info.value.headers


async def test_wfq_scheduler_prevents_noisy_tenant_starvation_and_bulkhead_isolates() -> None:
    """Tenant B jumps ahead of Tenant A's deep queue under WFQ; bulkheads stay isolated."""
    metrics = MetricsRegistry()
    scheduler = WeightedFairScheduler(
        max_concurrency=1,
        max_queue_size=64,
        default_wait_timeout_seconds=5.0,
        per_tenant_soft_cap=1,
        metrics=metrics,
    )
    tenant_a = uuid4()
    tenant_b = uuid4()
    entered_initial = asyncio.Event()
    release_initial = asyncio.Event()
    completion_order: list[str] = []

    async def _run_job(tid: Any, label: str, weight: int) -> None:
        async with scheduler.schedule(tenant_id=tid, weight=weight, cost=1):
            if label == "A-initial":
                entered_initial.set()
                await release_initial.wait()
            completion_order.append(label)

    # Occupy the single active slot cleanly before queueing 6 backlogged Tenant A jobs.
    initial_a = asyncio.create_task(_run_job(tenant_a, "A-initial", weight=100))
    await entered_initial.wait()
    flood_tasks = [asyncio.create_task(_run_job(tenant_a, f"A-{i}", weight=100)) for i in range(6)]
    await asyncio.sleep(0)

    # Enqueue Tenant B: virtual finish time must put B ahead of all 6 queued Tenant A tasks!
    task_b = asyncio.create_task(_run_job(tenant_b, "B-priority", weight=100))
    await asyncio.sleep(0)
    release_initial.set()
    await asyncio.gather(initial_a, task_b, *flood_tasks)

    assert completion_order.index("B-priority") <= 2
    assert completion_order.index("B-priority") < completion_order.index("A-1")

    llm_pool = BulkheadPool(name="llm", max_concurrency=1, wait_timeout_seconds=0.05)
    ingest_pool = BulkheadPool(name="ingest", max_concurrency=1, wait_timeout_seconds=0.05)
    async with llm_pool.acquire():
        with pytest.raises(AegisError) as sat:
            async with llm_pool.acquire():
                pass
        assert sat.value.status_code == 503
        # Separate ingest bulkhead remains completely unaffected.
        async with ingest_pool.acquire():
            assert ingest_pool.active_count == 1

    # Hard per-tenant concurrency cap prevents a tenant from taking idle global slots.
    cap_scheduler = WeightedFairScheduler(max_concurrency=4, max_queue_size=16)
    active_a = 0
    max_seen_a = 0
    a_entered = asyncio.Event()
    a_release = asyncio.Event()

    async def _capped_a() -> None:
        nonlocal active_a, max_seen_a
        async with cap_scheduler.schedule(tenant_id=tenant_a, weight=50, tenant_max_concurrency=1):
            active_a += 1
            max_seen_a = max(max_seen_a, active_a)
            a_entered.set()
            await a_release.wait()
            active_a -= 1

    t1 = asyncio.create_task(_capped_a())
    await a_entered.wait()
    t2 = asyncio.create_task(_capped_a())
    await asyncio.sleep(0)
    # While A is capped at 1 active slot (out of 4), B runs immediately without waiting on A!
    async with cap_scheduler.schedule(tenant_id=tenant_b, weight=200, tenant_max_concurrency=2):
        assert max_seen_a == 1
    a_release.set()
    await asyncio.gather(t1, t2)
    assert max_seen_a == 1


async def test_security_hardening_middleware_headers_depth_size_cors_and_timeout() -> None:
    """Middleware enforces security headers, CORS allow-list, JSON depth, size, & timeout."""
    from fastapi.middleware.cors import CORSMiddleware

    app = FastAPI()
    register_exception_handlers(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["https://app.aegis.example"],
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.add_middleware(
        SecurityHardeningMiddleware,
        max_body_size_bytes=1024,
        max_upload_bytes=4096,
        max_json_depth=4,
        request_timeout_seconds=0.5,
        csp_policy="default-src 'self'; object-src 'none'",
        enable_hsts=True,
    )

    @app.post("/v1/echo")
    async def echo(body: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "keys": list(body.keys())}

    @app.get("/v1/slow")
    async def slow() -> dict[str, bool]:
        await asyncio.sleep(1.0)
        return {"ok": True}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        ok_resp = await client.post(
            "/v1/echo",
            json={"a": {"b": {"c": 1}}},
            headers={"Origin": "https://app.aegis.example"},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.headers["x-content-type-options"] == "nosniff"
        assert ok_resp.headers["x-frame-options"] == "DENY"
        assert ok_resp.headers["referrer-policy"] == "no-referrer"
        assert "strict-transport-security" in ok_resp.headers
        assert ok_resp.headers["cache-control"] == "no-store"
        assert ok_resp.headers["access-control-allow-origin"] == "https://app.aegis.example"

        evil_cors = await client.get("/v1/echo", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in evil_cors.headers

        deep_resp = await client.post(
            "/v1/echo",
            json={"a": {"b": {"c": {"d": {"e": 99}}}}},
        )
        assert deep_resp.status_code == 422
        assert "nesting depth" in deep_resp.json()["detail"]

        big_resp = await client.post("/v1/echo", json={"pad": "x" * 2048})
        assert big_resp.status_code == 413

        timeout_resp = await client.get("/v1/slow")
        assert timeout_resp.status_code == 504
        assert timeout_resp.json()["code"] == ErrorCode.DEPENDENCY_UNAVAILABLE

    with pytest.raises(ValueError, match="nesting depth"):
        validate_json_depth([[[[[1]]]]], max_depth=4)


async def test_audit_chain_merkle_tree_worm_stores_and_tamper_pinpointing(tmp_path: Path) -> None:
    """Audit SHA-256 chain and Merkle root catch tampering, truncation, & tail rewrites."""
    tid_a = uuid4()
    tid_b = uuid4()

    def _make_chain(tid: Any, count: int) -> list[AuditLog]:
        rows: list[AuditLog] = []
        prev = GENESIS_PREV_HASH
        for seq in range(1, count + 1):
            p_hash = compute_audit_payload_hash({"seq": seq})
            h = compute_audit_entry_hash(
                tenant_id=tid,
                seq=seq,
                actor="user:1",
                action="doc.created",
                resource=f"doc:{seq}",
                payload_hash=p_hash,
                prev_hash=prev,
            )
            rows.append(
                AuditLog(
                    id=uuid4(),
                    tenant_id=tid,
                    seq=seq,
                    actor="user:1",
                    action="doc.created",
                    resource=f"doc:{seq}",
                    trace_id=f"req-{seq}",
                    payload_hash=p_hash,
                    prev_hash=prev,
                    hash=h,
                )
            )
            prev = h
        return rows

    chain_a = _make_chain(tid_a, 3)
    chain_b = _make_chain(tid_b, 2)
    res_a = verify_audit_rows(tenant_id=tid_a, rows=chain_a)
    assert res_a.valid and res_a.checked_count == 3

    manifest = build_merkle_root(
        [
            TenantChainHead(tenant_id=str(tid_a), seq=res_a.head_seq, head_hash=res_a.head_hash),
            TenantChainHead(
                tenant_id=str(tid_b),
                seq=int(chain_b[-1].seq),
                head_hash=chain_b[-1].hash,
            ),
        ]
    )
    assert manifest.leaf_count == 2

    # Local WORM write-once semantics reject overwriting same anchor_id.
    local_worm = LocalWormAnchorStore(tmp_path / "worm")
    retention = datetime.now(UTC) + timedelta(days=365)
    receipt = await local_worm.write_anchor(
        anchor_id="anchor_1",
        payload={"merkle_root": manifest.merkle_root, "heads": manifest.heads},
        retention_until=retention,
    )
    loaded = await local_worm.read_anchor(uri=receipt.uri)
    assert loaded["merkle_root"] == manifest.merkle_root
    with pytest.raises(FileExistsError):
        await local_worm.write_anchor(
            anchor_id="anchor_1",
            payload={"merkle_root": "overwrite"},
            retention_until=retention,
        )

    # Verify S3ObjectLockWormStore passes ObjectLockMode='COMPLIANCE' cleanly.
    captured_puts: list[dict[str, Any]] = []

    class _FakeS3:
        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            captured_puts.append(kwargs)
            return {"VersionId": "v-worm-1"}

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            _ = kwargs
            return {"Body": BytesIO(json.dumps({"merkle_root": manifest.merkle_root}).encode())}

    s3_worm = S3ObjectLockWormStore(bucket="aegis-audit", client=_FakeS3())
    s3_receipt = await s3_worm.write_anchor(
        anchor_id="anchor_s3_1",
        payload={"merkle_root": manifest.merkle_root},
        retention_until=retention,
    )
    assert s3_receipt.version_id == "v-worm-1"
    assert captured_puts[0]["ObjectLockMode"] == "COMPLIANCE"
    assert captured_puts[0]["ObjectLockRetainUntilDate"] == retention

    # Tamper row seq=2 in chain_a -> verify_audit_rows identifies seq=2 explicitly!
    target_id = chain_a[1].id
    chain_a[1].action = "tampered.action"
    broken = verify_audit_rows(tenant_id=tid_a, rows=chain_a)
    assert not broken.valid
    assert broken.first_broken_seq == 2
    assert broken.first_broken_id == target_id
    assert broken.reason == "entry_hash_mismatch"

    # Rewriting entire tail changes hash at anchored seq=3 -> anchor mismatch detects rewrite.
    mismatches = verify_anchor_snapshot(
        expected_root=manifest.merkle_root,
        anchored_heads=manifest.heads,
        historical_hash_lookup={(str(tid_a), 3): "f" * 64, (str(tid_b), 2): chain_b[-1].hash},
        latest_seq_lookup={str(tid_a): 3, str(tid_b): 2},
    )
    assert any("anchor_hash_mismatch_at_seq=3" in m for m in mismatches)


async def test_jwks_circuit_breaker_and_idempotency_validation() -> None:
    """JwkCache trips circuit breaker on errors; Idempotency-Key rejects invalid headers."""
    calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        _ = request
        calls += 1
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        cache = JwkCache(
            jwks_url="https://idp.example/jwks",
            http_client=http_client,
            force_refresh_cooldown_seconds=0,
            circuit_failure_threshold=2,
            circuit_recovery_seconds=60.0,
        )
        for _ in range(4):
            with pytest.raises(AegisError):
                await cache.get_signing_key("missing-kid")
        assert calls == 2  # Opened after 2 failures; remaining calls blocked by breaker!

    assert compute_request_hash({"b": 2, "a": 1}) == compute_request_hash({"a": 1, "b": 2})

    req_bad = type("Req", (), {"headers": {"idempotency-key": "bad key with spaces!"}})()
    with pytest.raises(AegisError) as exc:
        extract_idempotency_key(req_bad)
    assert exc.value.status_code == 400


def test_api_key_auth_cache_eviction_and_expiry() -> None:
    """ApiKeyAuthCache immediately evicts revoked keys/tenants and rejects expired entries."""
    cache = ApiKeyAuthCache(ttl_seconds=10.0)
    tid = uuid4()
    kid = uuid4()
    principal = Principal(
        subject="user:test-subject",
        user_id=None,
        tenant_id=tid,
        tenant_slug="orbit",
        role=Role.ANALYST,
        auth_method="api_key",
        scopes=frozenset(),
        effective_permissions=permissions_for_role(Role.ANALYST),
        api_key_id=kid,
    )
    active = _CachedApiKey(
        secret_hash="abc",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        principal=principal,
    )
    cache.set("prefix-alpha", active)
    assert cache.get("prefix-alpha") is active

    cache.invalidate_key(kid)
    assert cache.get("prefix-alpha") is None

    cache.set("prefix-alpha", active)
    cache.invalidate_tenant(tid)
    assert cache.get("prefix-alpha") is None

    expired = _CachedApiKey(
        secret_hash="abc",
        expires_at=datetime.now(UTC) - timedelta(seconds=1),
        principal=principal,
    )
    cache.set("prefix-expired", expired)
    assert cache.get("prefix-expired") is None


async def test_root_redirects_and_swagger_docs_csp_allows_assets() -> None:
    """Root redirects to /v1/docs, /v1/docs permits Swagger CDN assets, and API CSP stays strict."""
    app = FastAPI(openapi_url="/v1/openapi.json", docs_url="/v1/docs", redoc_url=None)
    app.add_middleware(
        SecurityHardeningMiddleware,
        max_body_size_bytes=4096,
        max_upload_bytes=8192,
        max_json_depth=8,
        request_timeout_seconds=5.0,
        csp_policy=(
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "frame-ancestors 'none'; base-uri 'self'"
        ),
        enable_hsts=False,
    )

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse(url="/v1/docs", status_code=307)

    @app.get("/v1/ping")
    async def ping() -> dict[str, bool]:
        return {"ok": True}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        follow_redirects=False,
    ) as client:
        root_resp = await client.get("/")
        assert root_resp.status_code == 307
        assert root_resp.headers["location"] == "/v1/docs"

        docs_resp = await client.get("/v1/docs")
        assert docs_resp.status_code == 200
        assert "https://cdn.jsdelivr.net" in docs_resp.headers["content-security-policy"]
        assert "'unsafe-inline'" in docs_resp.headers["content-security-policy"]

        api_resp = await client.get("/v1/ping")
        assert api_resp.status_code == 200
        assert "https://cdn.jsdelivr.net" not in api_resp.headers["content-security-policy"]
        assert "default-src 'self'" in api_resp.headers["content-security-policy"]
