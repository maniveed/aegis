"""Liveness and readiness endpoints for container orchestration and load balancers."""

import asyncio
import logging

from fastapi import APIRouter, Request
from pydantic import BaseModel

from aegis.core.errors import AegisError, ErrorCode
from aegis.core.rbac import public_route
from aegis.core.state import AppState, DependencyProbe

logger = logging.getLogger("aegis.health")

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    """Liveness response payload."""

    status: str


class ReadyResponse(BaseModel):
    """Readiness response payload detailing core dependency status."""

    status: str
    checks: dict[str, str]


@router.get("/healthz", operation_id="healthz", response_model=HealthResponse)
@public_route
async def healthz() -> HealthResponse:
    """Return HTTP 200 when the API event loop is alive and accepting requests."""
    return HealthResponse(status="ok")


@router.get("/readyz", operation_id="readyz", response_model=ReadyResponse)
@public_route
async def readyz(request: Request) -> ReadyResponse:
    """Verify PostgreSQL and Redis availability before admitting traffic."""
    state: AppState = request.app.state.aegis
    timeout = state.settings.readiness_timeout_seconds

    async def _run_probe(name: str, probe: DependencyProbe) -> bool:
        try:
            await asyncio.wait_for(probe(), timeout=timeout)
        except Exception as exc:
            logger.warning(
                "Dependency readiness check failed",
                extra={"dependency": name, "exc_type": type(exc).__name__},
            )
            return False
        return True

    pg_ok, redis_ok = await asyncio.gather(
        _run_probe("postgres", state.postgres_probe),
        _run_probe("redis", state.redis_probe),
    )

    if not (pg_ok and redis_ok):
        failed = [name for name, ok in (("postgres", pg_ok), ("redis", redis_ok)) if not ok]
        raise AegisError(
            status_code=503,
            code=ErrorCode.DEPENDENCY_UNAVAILABLE,
            title="Service dependencies unavailable",
            detail=f"Readiness checks failed for: {', '.join(failed)}.",
        )

    return ReadyResponse(
        status="ready",
        checks={"postgres": "ok", "redis": "ok"},
    )
