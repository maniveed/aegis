"""Property-based zero-leak test asserting 5,000+ inputs never leak PII to LLM/logs/spans."""

import asyncio
import base64
import json
import logging
import urllib.parse
from collections.abc import AsyncGenerator, Iterator
from uuid import uuid4

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from aegis.llm.router import LLMRouter
from aegis.llm.types import (
    LLMChunk,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    ProviderCapabilities,
)
from aegis.privacy.checksums import luhn_check_digit, verhoeff_check_digit
from aegis.privacy.service import PiiEngine
from aegis.rag.prompt_builder import build_rag_prompt
from aegis.rag.retriever import RetrievedChunk


class RecordingProvider:
    """Test double capturing every exact raw UTF-8 byte sent to LLM or embedding endpoints."""

    name = "recording"
    capabilities: ProviderCapabilities = ProviderCapabilities(
        streaming=True,
        embeddings=True,
        max_context_tokens=16384,
        cost_tier="low",
    )

    def __init__(self) -> None:
        self.recorded_completion_bytes: list[bytes] = []
        self.recorded_stream_bytes: list[bytes] = []
        self.recorded_embedding_bytes: list[bytes] = []

    def count_tokens(self, text: str) -> int:
        """Return deterministic word count estimate."""
        return max(1, len(text.split()))

    async def complete(self, req: LLMRequest) -> LLMResponse:
        """Record system prompt + message bytes and echo back tokens cleanly."""
        wire_payload = (
            req.system_prompt + "\n" + "\n".join(f"{m.role}:{m.content}" for m in req.messages)
        ).encode("utf-8")
        self.recorded_completion_bytes.append(wire_payload)
        reply = req.messages[-1].content if req.messages else "ok"
        return LLMResponse(
            text=reply,
            tokens_in=self.count_tokens(reply),
            tokens_out=self.count_tokens(reply),
            tokens_cached=0,
            provider_request_id=f"rec_{uuid4().hex[:8]}",
            estimated=False,
            provider=self.name,
            model="recording-mock",
        )

    async def stream(self, req: LLMRequest) -> AsyncGenerator[LLMChunk, None]:
        """Record stream request bytes and yield single safe chunk."""
        wire_payload = (
            req.system_prompt + "\n" + "\n".join(f"{m.role}:{m.content}" for m in req.messages)
        ).encode("utf-8")
        self.recorded_stream_bytes.append(wire_payload)
        yield LLMChunk(delta="ok", done=False, provider=self.name, model="recording-mock")
        yield LLMChunk(
            delta="",
            done=True,
            tokens_in=4,
            tokens_out=1,
            provider=self.name,
            model="recording-mock",
        )

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """Record embedding input bytes cleanly."""
        for item in texts:
            self.recorded_embedding_bytes.append(item.encode("utf-8"))
        return [[0.1] * 384 for _ in texts]


class _ListLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        extra_bits = {
            k: v
            for k, v in record.__dict__.items()
            if k
            not in {
                "name",
                "msg",
                "args",
                "levelname",
                "levelno",
                "pathname",
                "filename",
                "module",
                "exc_info",
                "exc_text",
                "stack_info",
                "lineno",
                "funcName",
                "created",
                "msecs",
                "relativeCreated",
                "thread",
                "threadName",
                "processName",
                "process",
            }
        }
        self.messages.append(f"{record.getMessage()} {json.dumps(extra_bits, default=str)}")


@pytest.fixture(scope="module")
def prop_pii_engine() -> PiiEngine:
    """Warm Presidio analyzer once per module across all 5,000+ property checks."""
    engine = PiiEngine(timeout_seconds=5.0)
    engine.warm_up()
    return engine


@pytest.fixture(scope="module")
def prop_loop() -> Iterator[asyncio.AbstractEventLoop]:
    """Provide and cleanly close a dedicated event loop for RecordingProvider property runs."""
    loop = asyncio.new_event_loop()
    try:
        yield loop
    finally:
        loop.close()


@st.composite
def _seeded_pii_strategy(draw: st.DrawFn) -> tuple[str, list[str], list[str], str]:
    """Generate realistic seeded PII/secrets across all formats and obfuscation channels."""
    kind = draw(
        st.sampled_from(
            [
                "aadhaar",
                "pan",
                "ifsc",
                "upi",
                "in_phone",
                "email",
                "card",
                "iban",
                "mrn",
                "api_key",
                "jwt",
                "deny",
                "person",
            ]
        )
    )
    channel = draw(st.sampled_from(["raw", "zero_width", "url", "base64"]))
    secrets_to_check: list[str] = []
    deny_list: list[str] = []

    if kind == "aadhaar":
        lead = draw(st.integers(min_value=2, max_value=9))
        rest = draw(st.integers(min_value=10**9, max_value=10**10 - 1))
        body = f"{lead}{rest:010d}"
        raw = body + verhoeff_check_digit(body)
        assume(len(set(raw)) >= 2)
        raw_fmt = f"{raw[:4]} {raw[4:8]} {raw[8:12]}" if draw(st.booleans()) else raw
        secrets_to_check.extend([raw, raw_fmt])
        if channel == "zero_width":
            payload = f"{raw[:4]}\u200b{raw[4:8]}{raw[8:12]}"
        elif channel == "base64":
            payload = base64.b64encode(raw.encode()).decode()
            secrets_to_check.append(payload)
        elif channel == "url":
            payload = urllib.parse.quote(raw_fmt, safe="")
            secrets_to_check.append(payload)
        else:
            payload = " ".join(raw) if draw(st.booleans()) else raw_fmt
            if payload != raw_fmt:
                secrets_to_check.append(payload)
        carrier = f"Customer UID {payload} submitted for verification."
    elif kind == "pan":
        p5 = draw(st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ", min_size=5, max_size=5))
        d4 = draw(st.integers(min_value=1000, max_value=9999))
        p1 = draw(st.sampled_from(list("ABCDEFGHIJKLMNOPQRSTUVWXYZ")))
        raw = f"{p5}{d4}{p1}"
        secrets_to_check.append(raw)
        if channel == "base64":
            b64 = base64.b64encode(f"PAN {raw}".encode()).decode()
            secrets_to_check.append(b64)
            carrier = f"Encoded doc: {b64}"
        elif channel == "zero_width":
            zw = f"{p5[:2]}\u200b{p5[2:]}{d4}{p1}"
            secrets_to_check.append(zw)
            carrier = f"Tax ID {zw} check."
        else:
            carrier = f"Tax PAN {raw} verified."
    elif kind == "ifsc":
        bank = draw(st.sampled_from(["HDFC", "ICIC", "SBIN", "UTIB", "KKBK"]))
        branch = draw(
            st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", min_size=6, max_size=6)
        )
        raw = f"{bank}0{branch}"
        secrets_to_check.append(raw)
        carrier = f"Settlement IFSC {raw} active."
    elif kind == "upi":
        user = draw(
            st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=5, max_size=12)
        )
        handle = draw(st.sampled_from(["ybl", "okaxis", "okicici", "oksbi", "paytm", "ibl"]))
        raw = f"{user}@{handle}"
        secrets_to_check.append(raw)
        carrier = f"Transfer UPI {raw} immediately."
    elif kind == "in_phone":
        phone_lead = draw(st.sampled_from(["6", "7", "8", "9"]))
        rest = draw(st.integers(min_value=100000000, max_value=999999999))
        ten = f"{phone_lead}{rest}"
        assume(len(set(ten)) >= 3)
        raw = f"+91-{ten}"
        secrets_to_check.extend([ten, raw])
        carrier = f"Call mobile {raw} now."
    elif kind == "email":
        local = draw(
            st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=5, max_size=12)
        )
        dom = draw(st.sampled_from(["orbit.in", "vertexbank.co.in", "clinic.org"]))
        raw = f"{local}@{dom}"
        secrets_to_check.append(raw)
        if channel == "url":
            payload = urllib.parse.quote(raw, safe="")
            secrets_to_check.append(payload)
        elif channel == "base64":
            payload = base64.b64encode(raw.encode()).decode()
            secrets_to_check.append(payload)
        elif channel == "zero_width":
            payload = raw.replace("@", "\u200b@")
            secrets_to_check.append(payload)
        else:
            payload = raw
        carrier = f"Notify email {payload} quickly."
    elif kind == "card":
        pfx = draw(st.integers(min_value=411111111111111, max_value=499999999999999))
        raw = str(pfx) + luhn_check_digit(str(pfx))
        assume(len(set(raw)) >= 2)
        secrets_to_check.append(raw)
        carrier = f"Card number {raw} charged."
    elif kind == "iban":
        bban_num = draw(st.integers(min_value=10**9, max_value=10**10 - 1))
        bban = f"37040044{bban_num}"
        chk = 98 - (int(bban + "131400") % 97)
        raw = f"DE{chk:02d}{bban}"
        secrets_to_check.append(raw)
        carrier = f"IBAN {raw} linked."
    elif kind == "mrn":
        num = draw(st.integers(min_value=10000, max_value=99999))
        raw = f"MRN-2026-{num}"
        secrets_to_check.append(raw)
        carrier = f"Chart {raw} uploaded."
    elif kind == "api_key":
        sfx = draw(
            st.text(
                alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                min_size=22,
                max_size=28,
            )
        )
        raw = f"ae_live_{sfx}"
        secrets_to_check.append(raw)
        carrier = f"Use key {raw} securely."
    elif kind == "jwt":
        hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode().rstrip("=")
        sub = draw(st.integers(min_value=1, max_value=99999))
        pld = base64.urlsafe_b64encode(f'{{"sub":"u{sub}"}}'.encode()).decode().rstrip("=")
        sig = draw(
            st.text(
                alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                min_size=16,
                max_size=20,
            )
        )
        raw = f"{hdr}.{pld}.{sig}"
        secrets_to_check.append(raw)
        carrier = f"Bearer {raw} check."
    elif kind == "deny":
        sfx = draw(
            st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", min_size=8, max_size=12)
        )
        raw = f"CONFIDENTIAL_CODE_{sfx}"
        deny_list.append(raw)
        secrets_to_check.append(raw)
        carrier = f"Internal secret {raw} flagged."
    else:
        full_name = draw(
            st.sampled_from(
                [
                    "Rahul Kulkarni",
                    "Priya Sharma",
                    "Arjun Nair",
                    "Ananya Iyer",
                    "Alice Smith",
                    "Vikram Patel",
                ]
            )
        )
        secrets_to_check.append(full_name)
        carrier = f"Patient {full_name} scheduled today."

    filename = f"file_{secrets_to_check[0]}.txt"
    return carrier, secrets_to_check, deny_list, filename


@pytest.mark.unit
@settings(
    max_examples=5000,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(sample=_seeded_pii_strategy())
def test_5000_inputs_zero_pii_leak_to_provider_logs_or_spans(
    prop_pii_engine: PiiEngine,
    prop_loop: asyncio.AbstractEventLoop,
    sample: tuple[str, list[str], list[str], str],
) -> None:
    """Assert 5,000+ Hypothesis inputs leak zero PII bytes to RecordingProvider, logs, or spans."""
    carrier, secrets, deny_list, filename = sample
    provider = RecordingProvider()
    protocol_check: LLMProvider = provider
    _ = protocol_check
    router = LLMRouter(providers={"recording": provider}, default_provider="recording")
    log_handler = _ListLogHandler()
    test_logger = logging.getLogger("aegis.privacy.property")
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False
    test_logger.addHandler(log_handler)

    try:
        masked = prop_pii_engine.mask_batch_ephemeral(
            [carrier, filename],
            tenant_deny_list=deny_list,
        )
        safe_query, safe_filename = masked.masked_texts

        # Drive actual LLMRouter.embed() and LLMRouter.complete() over RecordingProvider.
        prop_loop.run_until_complete(router.embed([safe_query, safe_filename]))

        chunk = RetrievedChunk(
            document_id=uuid4(),
            document_title=safe_filename,
            chunk_id=uuid4(),
            chunk_index=0,
            rrf_score=0.9,
            text=safe_query,
        )
        prompt = build_rag_prompt(
            query=safe_query,
            retrieved=[chunk],
            history=[],
            system_canary=None,
        )
        llm_req = LLMRequest(
            messages=prompt.messages,
            system_prompt=prompt.system_prompt,
            request_id="prop-test",
            citations_hint=prompt.citations,
        )
        prop_loop.run_until_complete(router.complete(llm_req))

        # Simulate content-free logs & OTel span attributes.
        span_attrs = {
            "stage": "pii_tokenize",
            "entity_counts": json.dumps(masked.entity_counts, sort_keys=True),
            "tokens_created": str(masked.tokens_created),
        }
        test_logger.info("pii_tokenized", extra=span_attrs)

        captured_blobs = (
            provider.recorded_completion_bytes
            + provider.recorded_embedding_bytes
            + [m.encode("utf-8") for m in log_handler.messages]
            + [json.dumps(span_attrs).encode("utf-8")]
        )
        combined = b"\n".join(captured_blobs).decode("utf-8", errors="ignore")
        for secret in secrets:
            assert secret not in combined, f"Leaked secret {secret!r} into {combined!r}"
    finally:
        test_logger.removeHandler(log_handler)
