"""Tenant-scoped live telemetry SSE stream (/v1/events) for stage, verdict, & cost ticks."""

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse

from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import TenantContext, get_tenant_context

router = APIRouter(prefix="/events", tags=["events"])


@router.get("", operation_id="streamTenantEvents")
@requires(Permission.USAGE_READ)
async def stream_tenant_events(
    request: Request,
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
    max_events: int | None = Query(default=None, ge=1, le=500),
) -> StreamingResponse:
    """Stream content-free stage verdicts, token counts, and micro-USD cost ticks via SSE."""
    state: AppState = request.app.state.aegis

    async def _stream() -> AsyncIterator[str]:
        sent = 0
        async for chunk in state.event_bus.subscribe(tenant_context.tenant_id):
            if await request.is_disconnected():
                break
            yield chunk
            if chunk.startswith("event: telemetry"):
                sent += 1
                if max_events is not None and sent >= max_events:
                    break

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
