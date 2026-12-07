"""Text normalization and bounded hidden-channel decoding for PII inspection."""

import base64
import binascii
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass

_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_URL_ENCODED_RUN_RE = re.compile(r"[A-Za-z0-9.~/%+-]*%[0-9A-Fa-f]{2}[A-Za-z0-9._~/%+-]*")
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/_-]{12,}={0,2})(?![A-Za-z0-9+/=])"
)
_HEX_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:0[xX])?([0-9A-Fa-f]{20,})(?![A-Za-z0-9])")
_SPACED_DIGITS_RE = re.compile(r"(?<!\d)(\d(?:[\s.\-]{1,3}\d){9,18})(?!\d)")
_DELIM_CHAR_RE = re.compile(r"[=_/\\:;,\[\]()\"']")
_FILE_EXT_RE = re.compile(r"\.(?:txt|md|pdf|docx|csv|json)(?![A-Za-z0-9])", re.IGNORECASE)

MAX_DECODE_DEPTH = 2
MAX_DECODED_BYTES = 4096


@dataclass(frozen=True, slots=True)
class EncodedCandidate:
    """Span within canonical text holding an obfuscated payload that decodes to readable text."""

    start: int
    end: int
    channel: str
    raw_span: str
    decoded_text: str


def strip_invisible_and_nfkc(text: str) -> str:
    """Normalize compatibility Unicode characters and remove zero-width/bidi controls."""
    cleaned = _INVISIBLE_CHARS_RE.sub("", text)
    return unicodedata.normalize("NFKC", cleaned)


def build_separator_view(text: str) -> str:
    """Create a 1-to-1 offset-aligned projection isolating identifiers wrapped in delimiters."""
    view = _DELIM_CHAR_RE.sub(" ", text)
    return _FILE_EXT_RE.sub(lambda m: " " * len(m.group(0)), view)


def _is_printable_text(raw: bytes) -> str | None:
    if not raw or len(raw) > MAX_DECODED_BYTES:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if len(decoded) < 4 or (printable_count / len(decoded)) < 0.85:
        return None
    return decoded


def _try_decode_base64(token: str) -> str | None:
    if len(token) < 12 or token.startswith("ae_live_") or token.startswith("ae_test_"):
        return None
    # Skip plain ASCII uppercase codes like 10-char PAN or 11-char IFSC without base64 cues.
    if token.isalnum() and len(token) < 16 and token.isupper():
        return None
    padded = token + ("=" * ((4 - (len(token) % 4)) % 4))
    for alt in (False, True):
        try:
            raw = (
                base64.urlsafe_b64decode(padded.encode("ascii"))
                if alt
                else base64.b64decode(padded.encode("ascii"), validate=True)
            )
        except (binascii.Error, ValueError):
            continue
        decoded = _is_printable_text(raw)
        if decoded is not None and decoded != token:
            return decoded
    return None


def _try_decode_hex(hex_digits: str) -> str | None:
    if len(hex_digits) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(hex_digits)
    except ValueError:
        return None
    return _is_printable_text(raw)


def extract_encoded_candidates(text: str) -> list[EncodedCandidate]:
    """Identify spaced-digit, URL-encoded, base64, and hex spans inside canonical text."""
    candidates: list[EncodedCandidate] = []

    for m in _URL_ENCODED_RUN_RE.finditer(text):
        span_text = m.group(0)
        unquoted = urllib.parse.unquote(span_text)
        if unquoted != span_text:
            candidates.append(
                EncodedCandidate(
                    start=m.start(),
                    end=m.end(),
                    channel="url_encoded",
                    raw_span=span_text,
                    decoded_text=strip_invisible_and_nfkc(unquoted),
                )
            )

    for m in _BASE64_CANDIDATE_RE.finditer(text):
        start, end = m.span(1)
        # Skip base64 sub-segments that are inside a dot-separated JWT token.
        prefix_dot = start > 0 and text[start - 1] == "."
        suffix_dot = end < len(text) and text[end] == "."
        if prefix_dot or suffix_dot:
            continue
        raw_token = m.group(1)
        decoded = _try_decode_base64(raw_token)
        if decoded is not None:
            candidates.append(
                EncodedCandidate(
                    start=start,
                    end=end,
                    channel="base64",
                    raw_span=raw_token,
                    decoded_text=strip_invisible_and_nfkc(decoded),
                )
            )

    for m in _HEX_CANDIDATE_RE.finditer(text):
        hex_digits = m.group(1)
        decoded_hex = _try_decode_hex(hex_digits)
        if decoded_hex is not None:
            candidates.append(
                EncodedCandidate(
                    start=m.start(),
                    end=m.end(),
                    channel="hex",
                    raw_span=m.group(0),
                    decoded_text=strip_invisible_and_nfkc(decoded_hex),
                )
            )

    for m in _SPACED_DIGITS_RE.finditer(text):
        raw_span = m.group(1)
        collapsed = re.sub(r"[\s.\-]+", "", raw_span)
        if len(collapsed) >= 10:
            candidates.append(
                EncodedCandidate(
                    start=m.start(1),
                    end=m.end(1),
                    channel="spaced_digits",
                    raw_span=raw_span,
                    decoded_text=collapsed,
                )
            )

    return candidates
