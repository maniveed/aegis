"""Weighted fair queueing scheduler and separate bulkheads for noisy-neighbor defense."""

import asyncio
import contextlib
import heapq
from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from uuid import UUID

from aegis.core.errors import AegisError, ErrorCode
from aegis.core.metrics import MetricsRegistry


class BulkheadPool:
    """Bounded async semaphore isolating pool saturation across subsystems cleanly."""

    def __init__(self, *, name: str, max_concurrency: int, wait_timeout_seconds: float) -> None:
        """Initialize named bulkhead protecting DB, LLM, or ingestion pools."""
        self.name = name
        self.max_concurrency = max(1, max_concurrency)
        self._wait_timeout = max(0.05, wait_timeout_seconds)
        self._sem = asyncio.Semaphore(self.max_concurrency)
        self._active = 0

    @property
    def active_count(self) -> int:
        """Return currently occupied slots inside this bulkhead."""
        return self._active

    @asynccontextmanager
    async def acquire(self, *, timeout_seconds: float | None = None) -> AsyncIterator[None]:
        """Acquire a bulkhead slot within timeout or fail fast with HTTP 503."""
        limit = timeout_seconds if timeout_seconds is not None else self._wait_timeout
        try:
            await asyncio.wait_for(self._sem.acquire(), timeout=limit)
        except TimeoutError as exc:
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Service busy",
                detail=f"Bulkhead '{self.name}' saturated; retry shortly.",
            ) from exc
        self._active += 1
        try:
            yield
        finally:
            self._active -= 1
            self._sem.release()


@dataclass(order=True, slots=True)
class _Waiter:
    virtual_finish: float
    seq: int
    tenant_id: UUID = field(compare=False)
    future: asyncio.Future[None] = field(compare=False)
    tenant_max_concurrency: int | None = field(default=None, compare=False)


class WeightedFairScheduler:
    """Virtual-time weighted fair scheduler preventing noisy tenants from starving peers."""

    def __init__(
        self,
        *,
        max_concurrency: int = 16,
        max_queue_size: int = 256,
        default_wait_timeout_seconds: float = 15.0,
        per_tenant_soft_cap: int | None = None,
        metrics: MetricsRegistry | None = None,
    ) -> None:
        """Initialize WFQ heap scheduler with work-conserving per-tenant concurrency guard."""
        self._max_concurrency = max(1, max_concurrency)
        self._max_queue_size = max(1, max_queue_size)
        self._default_timeout = max(0.05, default_wait_timeout_seconds)
        self._soft_cap = (
            max(1, per_tenant_soft_cap)
            if per_tenant_soft_cap is not None
            else max(1, self._max_concurrency // 2)
        )
        self._metrics = metrics

        self._lock = asyncio.Lock()
        self._active_total = 0
        self._active_per_tenant: dict[UUID, int] = defaultdict(int)
        self._tenant_vfinish: dict[UUID, float] = defaultdict(float)
        self._global_vtime = 0.0
        self._seq = 0
        self._heap: list[_Waiter] = []

    def _update_depth_metric(self) -> None:
        if self._metrics is not None:
            live = sum(1 for item in self._heap if not item.future.done())
            self._metrics.wfq_queue_depth.set(float(live))

    def _can_grant_immediately(
        self,
        tenant_id: UUID,
        *,
        tenant_max_concurrency: int | None = None,
    ) -> bool:
        if self._active_total >= self._max_concurrency:
            return False
        if tenant_max_concurrency is not None and (
            self._active_per_tenant[tenant_id] >= max(1, tenant_max_concurrency)
        ):
            return False
        if self._heap and self._active_per_tenant[tenant_id] >= self._soft_cap:
            other_waiting = any(
                not w.future.done() and w.tenant_id != tenant_id for w in self._heap
            )
            if other_waiting:
                return False
        return True

    def _is_hard_blocked(self, waiter: _Waiter) -> bool:
        if waiter.tenant_max_concurrency is None:
            return False
        return self._active_per_tenant[waiter.tenant_id] >= max(1, waiter.tenant_max_concurrency)

    def _pop_next_waiter(self) -> _Waiter | None:
        soft_deferred: list[_Waiter] = []
        hard_blocked: list[_Waiter] = []
        chosen: _Waiter | None = None

        while self._heap:
            candidate = heapq.heappop(self._heap)
            if candidate.future.done():
                continue
            if self._is_hard_blocked(candidate):
                hard_blocked.append(candidate)
                continue
            other_exists = any(
                not w.future.done()
                and w.tenant_id != candidate.tenant_id
                and not self._is_hard_blocked(w)
                for w in self._heap
            ) or any(w.tenant_id != candidate.tenant_id for w in soft_deferred)
            if other_exists and self._active_per_tenant[candidate.tenant_id] >= self._soft_cap:
                soft_deferred.append(candidate)
                continue
            chosen = candidate
            break

        if chosen is None and soft_deferred:
            chosen = soft_deferred.pop(0)
        for item in hard_blocked:
            heapq.heappush(self._heap, item)
        for item in soft_deferred:
            heapq.heappush(self._heap, item)
        return chosen

    def _advance_dispatch(self) -> None:
        while self._active_total < self._max_concurrency and self._heap:
            waiter = self._pop_next_waiter()
            if waiter is None:
                break
            self._active_total += 1
            self._active_per_tenant[waiter.tenant_id] += 1
            self._global_vtime = max(self._global_vtime, waiter.virtual_finish)
            if not waiter.future.done():
                waiter.future.set_result(None)
        self._update_depth_metric()

    @asynccontextmanager
    async def schedule(
        self,
        *,
        tenant_id: UUID,
        weight: int = 100,
        cost: int = 1,
        timeout_seconds: float | None = None,
        tenant_max_concurrency: int | None = None,
    ) -> AsyncIterator[None]:
        """Wait fairly in virtual-time order for an execution slot across tenant queues."""
        limit = timeout_seconds if timeout_seconds is not None else self._default_timeout
        eff_weight = max(1, weight)
        work = float(max(1, cost)) / float(eff_weight)

        waiter: _Waiter | None = None
        async with self._lock:
            vstart = max(self._global_vtime, self._tenant_vfinish.get(tenant_id, 0.0))
            vfinish = vstart + work
            self._tenant_vfinish[tenant_id] = vfinish

            if self._can_grant_immediately(
                tenant_id,
                tenant_max_concurrency=tenant_max_concurrency,
            ):
                self._active_total += 1
                self._active_per_tenant[tenant_id] += 1
                self._global_vtime = max(self._global_vtime, vfinish)
            else:
                live_len = sum(1 for item in self._heap if not item.future.done())
                if live_len >= self._max_queue_size:
                    if self._metrics is not None:
                        self._metrics.record_limiter_rejection(
                            tenant_id=tenant_id,
                            limit_kind="wfq_queue_full",
                        )
                    raise AegisError(
                        status_code=429,
                        code=ErrorCode.RATE_LIMITED,
                        title="Scheduler queue full",
                        detail="LLM execution queue saturated; retry shortly.",
                        headers={"Retry-After": "1"},
                    )
                loop = asyncio.get_running_loop()
                fut: asyncio.Future[None] = loop.create_future()
                self._seq += 1
                waiter = _Waiter(
                    virtual_finish=vfinish,
                    seq=self._seq,
                    tenant_id=tenant_id,
                    future=fut,
                    tenant_max_concurrency=tenant_max_concurrency,
                )
                heapq.heappush(self._heap, waiter)
                self._update_depth_metric()

        acquired_slot = waiter is None
        if waiter is not None:
            try:
                await asyncio.wait_for(waiter.future, timeout=limit)
                acquired_slot = True
            except BaseException as exc:
                async with self._lock:
                    was_granted = waiter.future.done() and not waiter.future.cancelled()
                    if not waiter.future.done():
                        waiter.future.cancel()
                    self._update_depth_metric()
                if was_granted:
                    await self._release_slot(tenant_id)
                if isinstance(exc, TimeoutError):
                    if self._metrics is not None:
                        self._metrics.record_limiter_rejection(
                            tenant_id=tenant_id,
                            limit_kind="wfq_timeout",
                        )
                    raise AegisError(
                        status_code=429,
                        code=ErrorCode.RATE_LIMITED,
                        title="Scheduler timeout",
                        detail="Timed out waiting in fair scheduler; retry shortly.",
                        headers={"Retry-After": "1"},
                    ) from exc
                raise

        try:
            yield
        finally:
            if acquired_slot:
                with contextlib.suppress(BaseException):
                    await self._release_slot(tenant_id)

    async def _release_slot(self, tenant_id: UUID) -> None:
        async with self._lock:
            self._active_total = max(0, self._active_total - 1)
            cur = self._active_per_tenant.get(tenant_id, 0)
            if cur <= 1:
                self._active_per_tenant.pop(tenant_id, None)
            else:
                self._active_per_tenant[tenant_id] = cur - 1
            self._advance_dispatch()
