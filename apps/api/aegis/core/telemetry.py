"""OpenTelemetry TracerProvider, RedactingSpanExporter, and W3C traceparent propagation."""

import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, cast

from fastapi import FastAPI
from opentelemetry import propagate, trace
from opentelemetry.context import Context
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.celery import CeleryInstrumentor
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.instrumentation.redis import RedisInstrumentor
from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, Span, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy.ext.asyncio import AsyncEngine

from aegis.core.redaction import scrub_mapping

AttributeVal = (
    str
    | bool
    | int
    | float
    | bytes
    | Sequence[str]
    | Sequence[int]
    | Sequence[float]
    | Sequence[bool]
)


def _sanitize_span(span: ReadableSpan) -> ReadableSpan:
    raw_attrs = dict(span.attributes) if span.attributes is not None else {}
    safe_attrs = scrub_mapping(raw_attrs)
    safe_events: list[Event] = []
    for ev in span.events:
        ev_attrs = dict(ev.attributes) if ev.attributes is not None else {}
        safe_events.append(
            Event(
                name=ev.name,
                attributes=scrub_mapping(ev_attrs),
                timestamp=ev.timestamp,
            )
        )
    return ReadableSpan(
        name=span.name,
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=safe_attrs,
        events=tuple(safe_events),
        links=span.links,
        kind=span.kind,
        status=span.status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class RedactingSpanExporter(SpanExporter):
    """Delegating SpanExporter that strips sensitive keys and scrubs PII from every span."""

    def __init__(self, inner: SpanExporter) -> None:
        """Wrap inner SpanExporter so zero sensitive span attributes escape."""
        self._inner = inner

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        """Sanitize spans recursively and forward to the configured upstream exporter."""
        sanitized = [_sanitize_span(span) for span in spans]
        return self._inner.export(sanitized)

    def shutdown(self) -> None:
        """Shut down the wrapped exporter cleanly."""
        self._inner.shutdown()

    def force_flush(self, timeout_millis: int = 30_000) -> bool:
        """Flush buffered spans cleanly via the wrapped exporter."""
        return self._inner.force_flush(timeout_millis=timeout_millis)


class _MuxSpanProcessor(SpanProcessor):
    """Thread-safe delegating SpanProcessor supporting repeated test & app lifecycles."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._processors: list[SpanProcessor] = []

    def register(self, processor: SpanProcessor) -> None:
        """Attach a child SpanProcessor so active spans flow into it immediately."""
        with self._lock:
            self._processors.append(processor)

    def unregister(self, processor: SpanProcessor) -> None:
        """Flush, shut down, and detach a lifecycle-scoped child SpanProcessor."""
        with self._lock:
            if processor in self._processors:
                self._processors.remove(processor)
        try:
            processor.force_flush()
        finally:
            processor.shutdown()

    def on_start(self, span: Span, parent_context: Context | None = None) -> None:
        """Dispatch span start to all registered child processors."""
        with self._lock:
            targets = list(self._processors)
        for proc in targets:
            proc.on_start(span, parent_context)

    def on_end(self, span: ReadableSpan) -> None:
        """Dispatch span completion to all registered child processors."""
        with self._lock:
            targets = list(self._processors)
        for proc in targets:
            proc.on_end(span)

    def force_flush(self, timeout_millis: int = 30_000) -> bool:
        """Flush all currently registered child processors."""
        with self._lock:
            targets = list(self._processors)
        return all(proc.force_flush(timeout_millis) for proc in targets)

    def shutdown(self) -> None:
        """Flush and shut down all currently registered child processors."""
        with self._lock:
            targets = list(self._processors)
            self._processors.clear()
        for proc in targets:
            proc.shutdown()


_ROOT_LOCK = threading.Lock()
_ROOT_PROVIDER: TracerProvider | None = None
_MUX_PROCESSOR: _MuxSpanProcessor | None = None


def _ensure_root_provider(resource: Resource) -> tuple[TracerProvider, _MuxSpanProcessor]:
    """Return process-wide TracerProvider and _MuxSpanProcessor without overwrite warnings."""
    global _ROOT_PROVIDER, _MUX_PROCESSOR
    with _ROOT_LOCK:
        if _ROOT_PROVIDER is None or _MUX_PROCESSOR is None:
            existing = trace.get_tracer_provider()
            mux = _MuxSpanProcessor()
            if isinstance(existing, TracerProvider):
                provider = existing
            else:
                provider = TracerProvider(resource=resource)
                trace.set_tracer_provider(provider)
            provider.add_span_processor(mux)
            _ROOT_PROVIDER = provider
            _MUX_PROCESSOR = mux
        return _ROOT_PROVIDER, _MUX_PROCESSOR


@dataclass(slots=True)
class TelemetryHandle:
    """Lifecycle handle owning OTel span processors and optional test span exporter."""

    provider: TracerProvider
    tracer: trace.Tracer
    in_memory_exporter: InMemorySpanExporter | None = None
    _mux: _MuxSpanProcessor | None = None
    _owned_processors: tuple[SpanProcessor, ...] = ()
    _instrumented_app: FastAPI | None = None
    _instrumented_engine: AsyncEngine | None = None

    def force_flush(self, timeout_millis: int = 5000) -> bool:
        """Flush owned span processors cleanly before inspection or shutdown."""
        if self._owned_processors:
            return all(p.force_flush(timeout_millis) for p in self._owned_processors)
        return self.provider.force_flush(timeout_millis=timeout_millis)

    def shutdown(self) -> None:
        """Uninstrument hooks cleanly and detach lifecycle-owned OTel span processors."""
        if self._instrumented_app is not None:
            FastAPIInstrumentor.uninstrument_app(self._instrumented_app)
            self._instrumented_app = None
        if self._instrumented_engine is not None:
            sqla_inst: Any = cast(Any, SQLAlchemyInstrumentor)()
            sqla_inst.uninstrument(engine=self._instrumented_engine.sync_engine)
            self._instrumented_engine = None
        if self._mux is not None:
            for proc in self._owned_processors:
                self._mux.unregister(proc)
        self._owned_processors = ()


def current_traceparent() -> str | None:
    """Serialize active W3C traceparent header for propagation across DB outbox or Celery."""
    carrier: dict[str, str] = {}
    propagate.inject(carrier)
    return carrier.get("traceparent")


def extract_traceparent_context(traceparent: str | None) -> Context | None:
    """Extract parent OTel Context from stored W3C traceparent string."""
    if not traceparent or not traceparent.strip():
        return None
    return propagate.extract({"traceparent": traceparent.strip()})


@contextmanager
def start_safe_span(
    name: str,
    *,
    attributes: Mapping[str, object] | None = None,
    parent_traceparent: str | None = None,
    tracer: trace.Tracer | None = None,
) -> Iterator[trace.Span]:
    """Open an OTel span pre-scrubbing initial attributes and linking optional traceparent."""
    resolved_tracer = tracer or trace.get_tracer("aegis.pipeline")
    parent_ctx = extract_traceparent_context(parent_traceparent)
    safe_attrs = scrub_mapping(dict(attributes)) if attributes else None
    with resolved_tracer.start_as_current_span(
        name,
        context=parent_ctx,
        attributes=safe_attrs,
    ) as span:
        yield span


def setup_telemetry(
    *,
    service_name: str,
    service_version: str,
    environment: str,
    exporter_endpoint: str | None = None,
    capture_in_memory: bool = False,
    fastapi_app: FastAPI | None = None,
    db_engine: AsyncEngine | None = None,
    instrument_libraries: bool = True,
) -> TelemetryHandle:
    """Configure OTel TracerProvider, RedactingSpanExporter, and auto-instrumentation hooks."""
    resource = Resource.create(
        {
            "service.name": service_name,
            "service.version": service_version,
            "deployment.environment": environment,
        }
    )
    provider, mux = _ensure_root_provider(resource)
    in_mem: InMemorySpanExporter | None = None
    owned_procs: list[SpanProcessor] = []

    if capture_in_memory:
        in_mem = InMemorySpanExporter()
        mem_proc = SimpleSpanProcessor(RedactingSpanExporter(in_mem))
        mux.register(mem_proc)
        owned_procs.append(mem_proc)

    if exporter_endpoint:
        otlp_exporter = OTLPSpanExporter(endpoint=exporter_endpoint)
        otlp_proc = BatchSpanProcessor(RedactingSpanExporter(otlp_exporter))
        mux.register(otlp_proc)
        owned_procs.append(otlp_proc)

    if instrument_libraries:
        redis_inst = cast(Any, RedisInstrumentor)()
        if not redis_inst.is_instrumented_by_opentelemetry:
            redis_inst.instrument(tracer_provider=provider)
        httpx_inst = cast(Any, HTTPXClientInstrumentor)()
        if not httpx_inst.is_instrumented_by_opentelemetry:
            httpx_inst.instrument(tracer_provider=provider)
        celery_inst = cast(Any, CeleryInstrumentor)()
        if not celery_inst.is_instrumented_by_opentelemetry:
            celery_inst.instrument(tracer_provider=provider)

    if fastapi_app is not None:
        FastAPIInstrumentor.instrument_app(
            fastapi_app,
            tracer_provider=provider,
            excluded_urls="healthz,readyz,metrics",
        )
    if db_engine is not None:
        sqla_inst = cast(Any, SQLAlchemyInstrumentor)()
        sqla_inst.instrument(
            engine=db_engine.sync_engine,
            tracer_provider=provider,
        )

    return TelemetryHandle(
        provider=provider,
        tracer=provider.get_tracer(service_name, service_version),
        in_memory_exporter=in_mem,
        _mux=mux,
        _owned_processors=tuple(owned_procs),
        _instrumented_app=fastapi_app,
        _instrumented_engine=db_engine,
    )
