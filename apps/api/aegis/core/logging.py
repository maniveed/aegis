"""Structured JSON logging with trace_id, span_id, tenant_id, request_id, and PII scrubbing."""

import json
import logging
import sys
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from typing import Any

from opentelemetry import trace

from aegis.core.redaction import is_forbidden_telemetry_key, scrub_sensitive_text, scrub_value

_REQUEST_ID_VAR: ContextVar[str | None] = ContextVar("aegis_request_id", default=None)
_TENANT_ID_VAR: ContextVar[str | None] = ContextVar("aegis_log_tenant_id", default=None)

_SAFE_EXTRA_KEYS = (
    "method",
    "path",
    "status_code",
    "duration_ms",
    "exc_type",
    "dependency",
    "alert_name",
    "alert_kind",
    "severity",
    "reason_codes",
    "critical_alert_count",
    "stage",
    "outcome",
    "layer",
    "period",
    "provider",
    "model",
    "tokens_in",
    "tokens_out",
    "cost_micros",
    "chunk_count",
    "deleted_count",
)


def get_request_id() -> str | None:
    """Return the active request_id for correlation across logs and errors."""
    return _REQUEST_ID_VAR.get()


def set_request_id(request_id: str | None) -> Token[str | None]:
    """Bind request_id into the current async execution context."""
    return _REQUEST_ID_VAR.set(request_id)


def reset_request_id(token: Token[str | None]) -> None:
    """Restore previous request_id context when a request completes."""
    _REQUEST_ID_VAR.reset(token)


def get_log_tenant_id() -> str | None:
    """Return the active tenant_id string for structured logging correlation."""
    return _TENANT_ID_VAR.get()


def set_log_tenant_id(tenant_id: str | None) -> Token[str | None]:
    """Bind tenant_id string into the active logging execution context."""
    return _TENANT_ID_VAR.set(tenant_id)


def reset_log_tenant_id(token: Token[str | None]) -> None:
    """Restore previous logging tenant_id context."""
    _TENANT_ID_VAR.reset(token)


def current_trace_and_span_ids() -> tuple[str | None, str | None]:
    """Return active OTel 32-hex trace_id and 16-hex span_id when a valid span is open."""
    span = trace.get_current_span()
    ctx = span.get_span_context()
    if not ctx.is_valid:
        return None, None
    return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"


class JsonLogFormatter(logging.Formatter):
    """Emit scrubbed single-line JSON log records correlated by trace_id and request_id."""

    def __init__(self, *, service_name: str) -> None:
        """Initialize formatter with fixed service identifier."""
        super().__init__()
        self._service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        """Serialize a LogRecord into scrubbed JSON without leaking prompts, PII, or secrets."""
        trace_id, span_id = current_trace_and_span_ids()
        tenant_id = getattr(record, "tenant_id", None) or get_log_tenant_id()

        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "service": self._service_name,
            "message": scrub_sensitive_text(record.getMessage()),
            "request_id": getattr(record, "request_id", None) or get_request_id(),
            "trace_id": getattr(record, "trace_id", None) or trace_id,
            "span_id": getattr(record, "span_id", None) or span_id,
            "tenant_id": tenant_id,
        }
        for key in _SAFE_EXTRA_KEYS:
            if is_forbidden_telemetry_key(key):
                continue
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = scrub_value(value)
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = record.exc_info[0].__name__
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def configure_logging(*, level: str, service_name: str) -> None:
    """Configure root and server loggers for single-line scrubbed JSON stdout output."""
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(JsonLogFormatter(service_name=service_name))

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)

    for logger_name, candidate in logging.Logger.manager.loggerDict.items():
        if logger_name.startswith("aegis") and isinstance(candidate, logging.Logger):
            candidate.disabled = False

    for logger_name in ("uvicorn", "uvicorn.error"):
        uv_logger = logging.getLogger(logger_name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True

    # Disable uvicorn's unstructured default access log; middleware handles JSON access logs.
    uv_access = logging.getLogger("uvicorn.access")
    uv_access.handlers.clear()
    uv_access.propagate = False
    uv_access.disabled = True
