"""Unit tests for /v1 health/readiness routes, JSON logging, and RFC 9457 errors."""

import io
import json
import logging

import httpx
from fastapi import APIRouter
from pydantic import BaseModel

from aegis.core.config import Settings
from aegis.core.errors import ErrorCode
from aegis.core.logging import JsonLogFormatter
from aegis.main import create_app


async def _ok_probe() -> None:
    return None


async def _failing_probe() -> None:
    raise RuntimeError("secret-dsn://user:pass@postgres:5432/aegis")


async def test_healthz_and_readyz_healthy() -> None:
    """Both /v1/healthz and /v1/readyz return 200 and echo X-Request-ID when healthy."""
    app = create_app(
        Settings(env="ci"),
        postgres_probe=_ok_probe,
        redis_probe=_ok_probe,
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        health_resp = await client.get("/v1/healthz", headers={"X-Request-ID": "req-health-1"})
        ready_resp = await client.get("/v1/readyz")

    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "ok"}
    assert health_resp.headers["x-request-id"] == "req-health-1"

    assert ready_resp.status_code == 200
    assert ready_resp.json() == {
        "status": "ready",
        "checks": {"postgres": "ok", "redis": "ok"},
    }
    assert ready_resp.headers["x-request-id"]


async def test_readyz_degraded_returns_problem_json_without_secret_leak() -> None:
    """Failed dependency probe returns 503 RFC 9457 problem+json without raw exception details."""
    app = create_app(
        Settings(env="ci"),
        postgres_probe=_failing_probe,
        redis_probe=_ok_probe,
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        resp = await client.get("/v1/readyz", headers={"X-Request-ID": "req-fail-1"})

    assert resp.status_code == 503
    assert resp.headers["content-type"].startswith("application/problem+json")
    body = resp.json()
    assert body["code"] == ErrorCode.DEPENDENCY_UNAVAILABLE
    assert body["status"] == 503
    assert body["request_id"] == "req-fail-1"
    assert "postgres" in body["detail"]
    assert "secret-dsn" not in resp.text
    assert "user:pass" not in resp.text


async def test_structured_json_logging_contains_request_id() -> None:
    """Every HTTP request produces a single-line JSON log record carrying request_id."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonLogFormatter(service_name="aegis-api"))

    app = create_app(
        Settings(env="ci"),
        postgres_probe=_ok_probe,
        redis_probe=_ok_probe,
    )
    http_logger = logging.getLogger("aegis.http")
    http_logger.addHandler(handler)
    try:
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client,
        ):
            resp = await client.get("/v1/healthz", headers={"X-Request-ID": "trace-req-42"})
        assert resp.status_code == 200
    finally:
        http_logger.removeHandler(handler)

    lines = [line for line in stream.getvalue().splitlines() if line.strip()]
    assert lines, "Expected at least one JSON access log line"
    parsed = [json.loads(line) for line in lines]
    http_entries = [entry for entry in parsed if entry["message"] == "http_request"]
    assert len(http_entries) == 1
    assert http_entries[0]["request_id"] == "trace-req-42"
    assert http_entries[0]["path"] == "/v1/healthz"
    assert http_entries[0]["status_code"] == 200


async def test_unsafe_request_id_is_replaced() -> None:
    """Malformed or injection-laden X-Request-ID headers are replaced with a safe UUID."""
    app = create_app(
        Settings(env="ci"),
        postgres_probe=_ok_probe,
        redis_probe=_ok_probe,
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        resp = await client.get("/v1/healthz", headers={"X-Request-ID": "bad id with spaces!"})

    returned_id = resp.headers["x-request-id"]
    assert returned_id != "bad id with spaces!"
    assert len(returned_id) == 32


async def test_problem_json_for_not_found_validation_and_unhandled_errors() -> None:
    """404, 422 validation errors, and 500 errors serialize cleanly as problem+json."""

    class EchoBody(BaseModel):
        count: int

    app = create_app(
        Settings(env="ci"),
        postgres_probe=_ok_probe,
        redis_probe=_ok_probe,
    )
    extra_router = APIRouter()

    @extra_router.post("/v1/test-validate")
    async def validate_endpoint(payload: EchoBody) -> dict[str, int]:
        return {"count": payload.count}

    @extra_router.get("/v1/test-crash")
    async def crash_endpoint() -> dict[str, str]:
        raise RuntimeError("sensitive internal traceback detail")

    app.include_router(extra_router)

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://testserver",
        ) as client,
    ):
        not_found = await client.get("/v1/does-not-exist")
        bad_body = await client.post("/v1/test-validate", json={"count": "not-an-int"})
        crashed = await client.get("/v1/test-crash", headers={"X-Request-ID": "req-crash-99"})

    assert not_found.status_code == 404
    assert not_found.headers["content-type"].startswith("application/problem+json")
    assert not_found.json()["code"] == ErrorCode.NOT_FOUND

    assert bad_body.status_code == 422
    assert bad_body.headers["content-type"].startswith("application/problem+json")
    assert bad_body.json()["code"] == ErrorCode.VALIDATION_ERROR
    assert "not-an-int" not in bad_body.text

    assert crashed.status_code == 500
    assert crashed.headers["content-type"].startswith("application/problem+json")
    assert crashed.json()["code"] == ErrorCode.INTERNAL_ERROR
    assert crashed.json()["request_id"] == "req-crash-99"
    assert crashed.headers["x-request-id"] == "req-crash-99"
    assert "sensitive internal" not in crashed.text
