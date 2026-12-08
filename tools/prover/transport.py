"""Non-buffering ASGI transport enabling live Server-Sent Events (SSE) testing over httpx."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from typing import Any

import httpx

_Message = MutableMapping[str, Any]
_Receive = Callable[[], Awaitable[_Message]]
_Send = Callable[[_Message], Awaitable[None]]
_ASGIApp = Callable[[_Message, _Receive, _Send], Awaitable[None]]


class _StreamingASGIByteStream(httpx.AsyncByteStream):
    """Yield ASGI body chunks incrementally without waiting for stream termination."""

    def __init__(
        self,
        *,
        chunks: asyncio.Queue[bytes | BaseException | None],
        closed: asyncio.Event,
        app_task: asyncio.Task[None],
        raise_app_exceptions: bool,
    ) -> None:
        self._chunks = chunks
        self._closed = closed
        self._app_task = app_task
        self._raise_app_exceptions = raise_app_exceptions

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            while True:
                item = await self._chunks.get()
                if item is None:
                    break
                if isinstance(item, BaseException):
                    if self._raise_app_exceptions:
                        raise item
                    break
                yield item
        finally:
            await self.aclose()

    async def aclose(self) -> None:
        """Signal HTTP disconnect cleanly and stop background ASGI app execution."""
        if not self._closed.is_set():
            self._closed.set()
        if not self._app_task.done():
            await asyncio.sleep(0)
            if not self._app_task.done():
                self._app_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._app_task


class StreamingASGITransport(httpx.AsyncBaseTransport):
    """Async httpx transport that streams ASGI responses concurrently as chunks are yielded."""

    def __init__(
        self,
        app: _ASGIApp,
        *,
        raise_app_exceptions: bool = True,
        root_path: str = "",
        client: tuple[str, int] = ("127.0.0.1", 123),
    ) -> None:
        """Bind an ASGI application for real-time streaming and regular HTTP requests."""
        self.app = app
        self.raise_app_exceptions = raise_app_exceptions
        self.root_path = root_path
        self.client = client

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Start the ASGI request task and return Response immediately upon headers."""
        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": request.method,
            "headers": [(k.lower(), v) for k, v in request.headers.raw],
            "scheme": request.url.scheme,
            "path": request.url.path,
            "raw_path": request.url.raw_path.split(b"?")[0],
            "query_string": request.url.query,
            "server": (request.url.host, request.url.port),
            "client": self.client,
            "root_path": self.root_path,
        }

        req_chunks: list[bytes] = []
        if isinstance(request.stream, httpx.AsyncByteStream):
            async for piece in request.stream:
                if piece:
                    req_chunks.append(piece)
        else:
            for piece in request.stream:
                if piece:
                    req_chunks.append(piece)
        req_body = b"".join(req_chunks)
        req_sent = False

        started = asyncio.Event()
        closed = asyncio.Event()
        chunks: asyncio.Queue[bytes | BaseException | None] = asyncio.Queue()
        status_code: int | None = None
        response_headers: list[tuple[bytes, bytes]] = []
        body_finished = False

        async def receive() -> _Message:
            nonlocal req_sent
            if not req_sent:
                req_sent = True
                return {"type": "http.request", "body": req_body, "more_body": False}
            if closed.is_set():
                return {"type": "http.disconnect"}
            await closed.wait()
            return {"type": "http.disconnect"}

        async def send(message: _Message) -> None:
            nonlocal status_code, response_headers, body_finished
            msg_type = message["type"]
            if msg_type == "http.response.start":
                status_code = int(message["status"])
                response_headers = list(message.get("headers", []))
                started.set()
            elif msg_type == "http.response.body":
                body = bytes(message.get("body", b""))
                more_body = bool(message.get("more_body", False))
                if body and request.method != "HEAD":
                    await chunks.put(body)
                if not more_body:
                    body_finished = True
                    closed.set()
                    await chunks.put(None)

        async def _run_app() -> None:
            try:
                await self.app(scope, receive, send)
            except BaseException as exc:
                if not started.is_set():
                    started.set()
                if not body_finished:
                    await chunks.put(exc)
                if self.raise_app_exceptions:
                    raise
            finally:
                if not body_finished:
                    closed.set()
                    await chunks.put(None)

        app_task = asyncio.create_task(_run_app())
        await started.wait()

        if status_code is None:
            if app_task.done():
                exc = app_task.exception()
                if exc is not None:
                    if self.raise_app_exceptions:
                        raise exc
                    status_code = 500
                    response_headers = []
            if status_code is None:
                status_code = 500

        stream = _StreamingASGIByteStream(
            chunks=chunks,
            closed=closed,
            app_task=app_task,
            raise_app_exceptions=self.raise_app_exceptions,
        )
        return httpx.Response(status_code=status_code, headers=response_headers, stream=stream)
