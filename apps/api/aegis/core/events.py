"""Tenant-scoped non-PII live pipeline event bus for /v1/events SSE streaming."""

import asyncio
import contextlib
import json
import logging
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator
from dataclasses import asdict, dataclass
from threading import Lock
from typing import Any, cast
from uuid import UUID, uuid4

from redis.asyncio import Redis
from redis.exceptions import RedisError

from aegis.core.logging import current_trace_and_span_ids, get_request_id
from aegis.core.redaction import scrub_sensitive_text

logger = logging.getLogger("aegis.events")


def event_channel_name(tenant_id: UUID) -> str:
    """Return isolated Redis Pub/Sub channel scoped strictly to a single tenant_id."""
    return f"aegis:events:{tenant_id}"


@dataclass(frozen=True, slots=True)
class TenantPipelineEvent:
    """Content-free live pipeline event consumed by the Phase 07/12 UI stream."""

    event_id: str
    event_type: str
    tenant_id: str
    request_id: str | None
    trace_id: str | None
    span_id: str | None
    stage: int | None
    stage_name: str | None
    outcome: str | None
    duration_ms: int | None
    tokens_in: int | None
    tokens_out: int | None
    cost_micros: int | None
    budget_degraded: bool
    ts_ms: int

    def to_json(self) -> str:
        """Serialize scrubbed event payload into single-line JSON."""
        raw = asdict(self)
        cleaned = {
            k: (scrub_sensitive_text(v) if isinstance(v, str) else v)
            for k, v in raw.items()
            if v is not None or k in {"event_type", "tenant_id", "budget_degraded", "ts_ms"}
        }
        return json.dumps(cleaned, separators=(",", ":"), ensure_ascii=True)


class TenantEventBus:
    """Publishes and subscribes tenant-scoped telemetry events via Redis + in-memory queue."""

    def __init__(self, *, redis: Redis | None = None, max_queue_size: int = 256) -> None:
        """Initialize per-tenant subscriber registries backed optionally by Redis Pub/Sub."""
        self._redis = redis
        self._max_queue_size = max_queue_size
        self._subscribers: dict[UUID, set[asyncio.Queue[str]]] = defaultdict(set)
        self._lock = Lock()

    def attach_redis(self, redis: Redis | None) -> None:
        """Attach or replace the async Redis client after app startup."""
        self._redis = redis

    async def publish(
        self,
        *,
        tenant_id: UUID,
        event_type: str,
        stage: int | None = None,
        stage_name: str | None = None,
        outcome: str | None = None,
        duration_ms: int | None = None,
        tokens_in: int | None = None,
        tokens_out: int | None = None,
        cost_micros: int | None = None,
        budget_degraded: bool = False,
        request_id: str | None = None,
    ) -> None:
        """Broadcast a content-free pipeline telemetry event strictly inside tenant_id scope."""
        trace_id, span_id = current_trace_and_span_ids()
        envelope = TenantPipelineEvent(
            event_id=uuid4().hex,
            event_type=scrub_sensitive_text(event_type)[:48],
            tenant_id=str(tenant_id),
            request_id=request_id or get_request_id(),
            trace_id=trace_id,
            span_id=span_id,
            stage=stage,
            stage_name=stage_name,
            outcome=outcome,
            duration_ms=duration_ms,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_micros=cost_micros,
            budget_degraded=budget_degraded,
            ts_ms=int(time.time() * 1000),
        )
        payload = envelope.to_json()

        with self._lock:
            queues = list(self._subscribers.get(tenant_id, ()))
        for queue in queues:
            if queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(payload)

        if self._redis is not None:
            try:
                await asyncio.wait_for(
                    self._redis.publish(event_channel_name(tenant_id), payload),
                    timeout=0.5,
                )
            except (RedisError, TimeoutError, OSError):
                logger.warning("redis_event_publish_failed")

    async def subscribe(
        self,
        tenant_id: UUID,
        *,
        heartbeat_seconds: float = 15.0,
    ) -> AsyncIterator[str]:
        """Yield serialized JSON event strings strictly for tenant_id until client disconnects."""
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=self._max_queue_size)
        with self._lock:
            self._subscribers[tenant_id].add(queue)

        redis_task: asyncio.Task[None] | None = None
        pubsub = None
        if self._redis is not None:
            try:
                pubsub = self._redis.pubsub()
                await pubsub.subscribe(event_channel_name(tenant_id))

                async def _pump_redis() -> None:
                    if pubsub is None:
                        return
                    try:
                        async for msg in pubsub.listen():
                            if msg.get("type") != "message":
                                continue
                            data = msg.get("data")
                            if not isinstance(data, str):
                                continue
                            if queue.full():
                                with contextlib.suppress(asyncio.QueueEmpty):
                                    queue.get_nowait()
                            with contextlib.suppress(asyncio.QueueFull):
                                queue.put_nowait(data)
                    except (asyncio.CancelledError, RedisError):
                        return

                redis_task = asyncio.create_task(_pump_redis())
            except RedisError:
                logger.warning("redis_event_subscribe_failed")
                pubsub = None

        try:
            seen_ids: deque[str] = deque(maxlen=512)
            # Emit initial handshake frame cleanly confirming tenant stream binding.
            ready_evt = TenantPipelineEvent(
                event_id=uuid4().hex,
                event_type="stream_connected",
                tenant_id=str(tenant_id),
                request_id=get_request_id(),
                trace_id=None,
                span_id=None,
                stage=None,
                stage_name=None,
                outcome="ok",
                duration_ms=None,
                tokens_in=None,
                tokens_out=None,
                cost_micros=None,
                budget_degraded=False,
                ts_ms=int(time.time() * 1000),
            )
            yield f"event: ready\ndata: {ready_evt.to_json()}\n\n"

            while True:
                try:
                    raw = await asyncio.wait_for(queue.get(), timeout=heartbeat_seconds)
                    try:
                        parsed_evt = json.loads(raw)
                        eid = str(parsed_evt.get("event_id", ""))
                    except ValueError:
                        eid = raw
                    if eid and eid in seen_ids:
                        continue
                    if eid:
                        seen_ids.append(eid)
                    yield f"event: telemetry\ndata: {raw}\n\n"
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            if redis_task is not None:
                redis_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await redis_task
            if pubsub is not None:
                with contextlib.suppress(RedisError):
                    await pubsub.unsubscribe(event_channel_name(tenant_id))
                    await cast(Any, pubsub).aclose()
            with self._lock:
                subs = self._subscribers.get(tenant_id)
                if subs is not None:
                    subs.discard(queue)
                    if not subs:
                        self._subscribers.pop(tenant_id, None)
