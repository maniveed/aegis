"""ASGI middleware for request correlation and structured HTTP access logging."""

import logging
import re
import time
from uuid import uuid4

from opentelemetry import trace
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from aegis.core.logging import get_log_tenant_id, reset_request_id, set_request_id

logger = logging.getLogger("aegis.http")

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
REQUEST_ID_HEADER = b"x-request-id"


def _extract_or_generate_request_id(headers: list[tuple[bytes, bytes]]) -> str:
    for name, value in headers:
        if name.lower() == REQUEST_ID_HEADER:
            candidate = value.decode("latin-1").strip()
            if _REQUEST_ID_PATTERN.fullmatch(candidate):
                return candidate
    return uuid4().hex


class RequestIdMiddleware:
    """Assign and propagate X-Request-ID across logs and responses without buffering streams."""

    def __init__(self, app: ASGIApp) -> None:
        """Wrap an ASGI application with request-id context management."""
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Bind request_id for HTTP scopes, append response header, and emit an access log."""
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        request_id = _extract_or_generate_request_id(headers)
        state = scope.get("state")
        if isinstance(state, dict):
            state["request_id"] = request_id
        else:
            scope["state"] = {"request_id": request_id}
        token = set_request_id(request_id)
        started = time.perf_counter()
        status_code = 500

        async def send_with_request_id(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                raw_headers: list[tuple[bytes, bytes]] = [
                    (k, v) for k, v in message.get("headers", []) if k.lower() != REQUEST_ID_HEADER
                ]
                raw_headers.append((REQUEST_ID_HEADER, request_id.encode("ascii")))
                message["headers"] = raw_headers
            await send(message)

        try:
            await self._app(scope, receive, send_with_request_id)
        finally:
            elapsed_seconds = max(0.0, time.perf_counter() - started)
            duration_ms = round(elapsed_seconds * 1000.0, 2)
            route_obj = scope.get("route")
            route_path = str(getattr(route_obj, "path", scope.get("path", "")))
            method_name = str(scope.get("method", ""))
            tid_str = get_log_tenant_id()
            span = trace.get_current_span()
            if span.is_recording():
                span.set_attribute("request.id", request_id)
                if tid_str is not None:
                    span.set_attribute("tenant.id", tid_str)

            app_obj = scope.get("app")
            app_state = getattr(app_obj, "state", None)
            aegis_state = getattr(app_state, "aegis", None)
            metrics = getattr(aegis_state, "metrics", None)
            if metrics is not None and route_path != "/metrics":
                metrics.record_http_request(
                    method=method_name,
                    route=route_path,
                    status_code=status_code,
                    duration_seconds=elapsed_seconds,
                )

            logger.info(
                "http_request",
                extra={
                    "method": method_name,
                    "path": str(scope.get("path", "")),
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                },
            )
            reset_request_id(token)
