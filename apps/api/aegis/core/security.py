"""HTTP security headers, JSON nesting depth limits, body caps, and request timeouts."""

import asyncio
import json
from collections.abc import Sequence
from typing import Any

from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from aegis.core.errors import ErrorCode, ProblemDetail

_SWAGGER_DOCS_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com; "
    "object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
)


def validate_json_depth(value: Any, *, max_depth: int) -> None:
    """Reject deeply nested JSON trees iteratively to prevent parser CPU/stack abuse."""
    if not isinstance(value, (dict, list)):
        return
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds maximum allowed ({max_depth}).")
        if isinstance(current, dict):
            for child in current.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
        elif isinstance(current, list):
            for child in current:
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))


def _header_value(headers: Sequence[tuple[bytes, bytes]], name: bytes) -> str | None:
    lower_target = name.lower()
    for key, val in headers:
        if key.lower() == lower_target:
            return val.decode("latin-1")
    return None


def _build_edge_problem(
    *,
    status_code: int,
    code: ErrorCode,
    title: str,
    detail: str,
    instance: str,
    request_id: str | None,
) -> JSONResponse:
    payload = ProblemDetail(
        type=f"urn:aegis:error:{code.value}",
        title=title,
        status=status_code,
        detail=detail,
        instance=instance,
        code=code,
        request_id=request_id,
    )
    headers = {"X-Request-ID": request_id} if request_id else None
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(exclude_none=True),
        media_type="application/problem+json",
        headers=headers,
    )


class SecurityHardeningMiddleware:
    """Non-buffering ASGI middleware adding security headers, depth/size limits & timeouts."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_body_size_bytes: int,
        max_upload_bytes: int,
        max_json_depth: int,
        request_timeout_seconds: float,
        csp_policy: str,
        enable_hsts: bool,
    ) -> None:
        """Configure edge HTTP hardening parameters cleanly."""
        self._app = app
        self._max_body = max(1024, max_body_size_bytes)
        self._max_upload = max(self._max_body, max_upload_bytes + 65_536)
        self._max_json_depth = max(4, max_json_depth)
        self._timeout = max(0.5, request_timeout_seconds)
        self._csp_policy = csp_policy
        self._enable_hsts = enable_hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Enforce size, JSON depth, timeouts, and security headers cleanly per request."""
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        state = scope.get("state")
        req_id = state.get("request_id") if isinstance(state, dict) else None
        req_id_str = req_id if isinstance(req_id, str) else None

        is_multipart = (
            (_header_value(headers, b"content-type") or "")
            .lower()
            .startswith("multipart/form-data")
        )
        size_limit = (
            self._max_upload if (path == "/v1/documents" and is_multipart) else self._max_body
        )

        content_length_raw = _header_value(headers, b"content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw.strip())
            except ValueError:
                resp = _build_edge_problem(
                    status_code=400,
                    code=ErrorCode.BAD_REQUEST,
                    title="Invalid Content-Length",
                    detail="Malformed Content-Length header.",
                    instance=path,
                    request_id=req_id_str,
                )
                await resp(scope, receive, send)
                return
            if content_length > size_limit:
                resp = _build_edge_problem(
                    status_code=413,
                    code=ErrorCode.BAD_REQUEST,
                    title="Payload too large",
                    detail=f"Request body exceeds maximum allowed size ({size_limit} bytes).",
                    instance=path,
                    request_id=req_id_str,
                )
                await resp(scope, receive, send)
                return

        content_type = (_header_value(headers, b"content-type") or "").lower()
        forwarded_receive = receive
        if "application/json" in content_type and scope.get("method", "GET") in {
            "POST",
            "PUT",
            "PATCH",
        }:
            chunks: list[bytes] = []
            total = 0
            while True:
                msg = await receive()
                if msg["type"] != "http.request":
                    break
                piece = bytes(msg.get("body", b""))
                total += len(piece)
                if total > size_limit:
                    resp = _build_edge_problem(
                        status_code=413,
                        code=ErrorCode.BAD_REQUEST,
                        title="Payload too large",
                        detail=f"Request body exceeds maximum allowed size ({size_limit} bytes).",
                        instance=path,
                        request_id=req_id_str,
                    )
                    await resp(scope, receive, send)
                    return
                if piece:
                    chunks.append(piece)
                if not msg.get("more_body", False):
                    break
            raw_body = b"".join(chunks)
            if raw_body.strip():
                try:
                    parsed_json = json.loads(raw_body)
                    validate_json_depth(parsed_json, max_depth=self._max_json_depth)
                except ValueError as exc:
                    resp = _build_edge_problem(
                        status_code=422,
                        code=ErrorCode.VALIDATION_ERROR,
                        title="Invalid JSON payload",
                        detail=str(exc) if "nesting depth" in str(exc) else "Malformed JSON body.",
                        instance=path,
                        request_id=req_id_str,
                    )
                    await resp(scope, receive, send)
                    return

            delivered = False

            async def _replay_receive() -> Message:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": raw_body, "more_body": False}
                return await receive()

            forwarded_receive = _replay_receive

        response_is_sse = path == "/v1/events"

        async def _send_with_headers(message: Message) -> None:
            nonlocal response_is_sse
            if message["type"] == "http.response.start":
                raw_hdrs: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                ctype = (_header_value(raw_hdrs, b"content-type") or "").lower()
                if "text/event-stream" in ctype:
                    response_is_sse = True
                present = {k.lower() for k, _ in raw_hdrs}
                csp_header = _SWAGGER_DOCS_CSP if path == "/v1/docs" else self._csp_policy
                defaults: list[tuple[bytes, bytes]] = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"content-security-policy", csp_header.encode("ascii")),
                ]
                if path.startswith("/v1/") and not response_is_sse:
                    defaults.append((b"cache-control", b"no-store"))
                if self._enable_hsts:
                    defaults.append(
                        (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
                    )
                for h_key, h_val in defaults:
                    if h_key not in present:
                        raw_hdrs.append((h_key, h_val))
                message["headers"] = raw_hdrs
            await send(message)

        if response_is_sse:
            await self._app(scope, forwarded_receive, _send_with_headers)
            return

        response_started = False

        async def _tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await _send_with_headers(message)

        try:
            async with asyncio.timeout(self._timeout):
                await self._app(scope, forwarded_receive, _tracking_send)
        except TimeoutError:
            if not response_started:
                resp = _build_edge_problem(
                    status_code=504,
                    code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                    title="Request timeout",
                    detail="Request processing exceeded deadline.",
                    instance=path,
                    request_id=req_id_str,
                )
                await resp(scope, forwarded_receive, _send_with_headers)
