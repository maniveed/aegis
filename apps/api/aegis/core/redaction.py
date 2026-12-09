"""Shared PII and secret redaction filters across logs, traces, metrics, and events."""

import re
from collections.abc import Mapping
from typing import Any

_SAFE_TOKEN_KEYS: frozenset[str] = frozenset(
    {
        "tokens_in",
        "tokens_out",
        "tokens_cached",
        "tokens.in",
        "tokens.out",
        "tokens.cached",
        "token_count",
        "tokens_created",
    }
)

_FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = (
    "prompt",
    "query",
    "content",
    "password",
    "secret",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "answer",
    "payload",
    "messages",
    "body",
)

_UUID_PREFIX_LB = r"(?<![0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-)"

_SCRUB_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"ae_live_[A-Za-z0-9_-]{6,}"), "[REDACTED:API_KEY]"),
    (
        re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
        "Bearer [REDACTED:SECRET]",
    ),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}"),
        "[REDACTED:JWT]",
    ),
    (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[REDACTED:PAN]"),
    (
        re.compile(_UUID_PREFIX_LB + r"\b[2-9][0-9]{3}(?:[\s-]?[0-9]{4}){2}\b"),
        "[REDACTED:AADHAAR]",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    (
        re.compile(_UUID_PREFIX_LB + r"(?:(?:\+91|91)[\s-]?|\b)[6-9][0-9]{9}\b"),
        "[REDACTED:PHONE]",
    ),
)


def is_forbidden_telemetry_key(key: str) -> bool:
    """Return True if attribute or log key could carry raw prompts, content, or credentials."""
    lowered = key.lower().strip()
    if lowered in _SAFE_TOKEN_KEYS:
        return False
    if lowered in {"token", "raw", "raw_text"}:
        return True
    if any(sub in lowered for sub in _FORBIDDEN_KEY_SUBSTRINGS):
        return True
    return "token" in lowered


def scrub_sensitive_text(text: str) -> str:
    """Scrub secret tokens and common PII formats before writing any telemetry string."""
    cleaned = text
    for pattern, replacement in _SCRUB_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def scrub_value(value: Any) -> Any:
    """Recursively sanitize nested telemetry values without raising on arbitrary primitives."""
    if isinstance(value, str):
        return scrub_sensitive_text(value)
    if isinstance(value, bytes):
        return "[REDACTED:BYTES]"
    if isinstance(value, Mapping):
        return scrub_mapping(value)
    if isinstance(value, (list, tuple)):
        return [scrub_value(item) for item in value]
    return value


def scrub_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Strip forbidden keys and scrub string/nested values from a telemetry attribute map."""
    sanitized: dict[str, Any] = {}
    for key, val in data.items():
        key_str = str(key)
        if is_forbidden_telemetry_key(key_str):
            sanitized[key_str] = "[REDACTED]"
            continue
        sanitized[key_str] = scrub_value(val)
    return sanitized
