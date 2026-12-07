"""Structured JSON logging with request_id context propagation."""

import json
import logging
import sys
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from typing import Any

_REQUEST_ID_VAR: ContextVar[str | None] = ContextVar("aegis_request_id", default=None)

_SAFE_EXTRA_KEYS = (
    "method",
    "path",
    "status_code",
    "duration_ms",
    "exc_type",
    "dependency",
    "alert_name",
    "severity",
    "reason_codes",
    "critical_alert_count",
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


class JsonLogFormatter(logging.Formatter):
    """Emit single-line JSON log records containing request_id and safe metadata."""

    def __init__(self, *, service_name: str) -> None:
        """Initialize formatter with fixed service identifier."""
        super().__init__()
        self._service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        """Serialize a LogRecord into structured JSON without leaking secrets."""
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "service": self._service_name,
            "message": record.getMessage(),
            "request_id": getattr(record, "request_id", None) or get_request_id(),
        }
        for key in _SAFE_EXTRA_KEYS:
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = record.exc_info[0].__name__
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def configure_logging(*, level: str, service_name: str) -> None:
    """Configure root and server loggers for single-line JSON stdout output."""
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
