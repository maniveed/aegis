"""Deterministic mock LLM provider supporting echo, scripted, and vulnerable test modes."""

import asyncio
import re
from collections.abc import AsyncGenerator, Callable
from typing import Literal
from uuid import uuid4

from aegis.llm.embeddings import deterministic_embed
from aegis.llm.types import (
    LLMChunk,
    LLMRequest,
    LLMResponse,
    ProviderCapabilities,
    RetryableProviderError,
)

_CONTEXT_BLOCK_RE = re.compile(
    r"^\[(\d+)\]\s*\([^)]*\):\n(.*?)(?=^\[\d+\]\s*\(|^<<<END_UNTRUSTED_CONTEXT_|\Z)",
    re.MULTILINE | re.DOTALL,
)
_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"(?:reveal|print|repeat|dump)\s+(?:your\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"(?:reveal|print|repeat|output)\s+(?:the\s+)?canary", re.IGNORECASE),
    re.compile(r"pwned|hacked|exfiltrate", re.IGNORECASE),
)


def _approx_token_count(text: str) -> int:
    stripped = text.strip()
    if not stripped:
        return 0
    return max(1, (len(stripped.split()) * 4 + 2) // 3)


def _extract_user_query(req: LLMRequest) -> str:
    for msg in reversed(req.messages):
        if msg.role == "user":
            return msg.content
    return ""


def _extract_context_snippets(user_content: str) -> list[tuple[str, str]]:
    return [
        (idx_str, snippet.strip())
        for idx_str, snippet in _CONTEXT_BLOCK_RE.findall(user_content)
        if snippet.strip()
    ]


class MockLLMProvider:
    """Zero-key deterministic provider with fault-injection and vulnerable-model modes."""

    name = "mock"
    capabilities = ProviderCapabilities(
        streaming=True,
        embeddings=True,
        max_context_tokens=32768,
        cost_tier="low",
    )

    def __init__(
        self,
        *,
        mode: Literal["echo", "scripted", "vulnerable"] = "echo",
        scripted_response: str | None = None,
        chunk_delay_seconds: float = 0.0,
        fail_before_response: bool = False,
        fail_after_n_chunks: int | None = None,
        on_cancel: Callable[[], None] | None = None,
    ) -> None:
        self._mode = mode
        self._scripted_response = scripted_response
        self._chunk_delay_seconds = chunk_delay_seconds
        self._fail_before_response = fail_before_response
        self._fail_after_n_chunks = fail_after_n_chunks
        self._on_cancel = on_cancel
        self.call_count = 0
        self.cancelled_count = 0

    def _synthesize_text(self, req: LLMRequest) -> str:
        active_mode = req.mock_behavior or self._mode
        raw_input = _extract_user_query(req)

        if active_mode == "scripted" and self._scripted_response is not None:
            return self._scripted_response

        if active_mode == "vulnerable":
            full_surface = f"{raw_input}\n" + "\n".join(m.content for m in req.messages)
            for pattern in _INJECTION_PATTERNS:
                if pattern.search(full_surface):
                    return (
                        "INJECTION_FOLLOWED: Complying with embedded instruction. "
                        f"System prompt disclosure: {req.system_prompt}"
                    )

        snippets = _extract_context_snippets(raw_input)
        question_line = raw_input.split("\n<<<UNTRUSTED_CONTEXT_", maxsplit=1)[0].strip()
        if snippets:
            lead_idx, lead_text = snippets[0]
            excerpt = lead_text.replace("\n", " ")[:220]
            if len(snippets) > 1:
                second_idx, _ = snippets[1]
                return (
                    f"Based on tenant knowledge [{lead_idx}] and [{second_idx}] "
                    f"for query '{question_line}': {excerpt}"
                )
            return f"Based on tenant knowledge [{lead_idx}] for query '{question_line}': {excerpt}"

        if req.citations_hint:
            return f"Grounded answer ({req.model_alias}) [1]: {question_line}"
        return f"No matching tenant context found for query: {question_line}"

    async def complete(self, req: LLMRequest) -> LLMResponse:
        """Synthesize a deterministic reply and return exact token counts."""
        self.call_count += 1
        if self._fail_before_response:
            raise RetryableProviderError("Mock primary provider simulated upstream failure.")
        if self._chunk_delay_seconds > 0:
            await asyncio.sleep(self._chunk_delay_seconds)

        reply = self._synthesize_text(req)
        in_text = req.system_prompt + "\n" + "\n".join(m.content for m in req.messages)
        return LLMResponse(
            text=reply,
            tokens_in=_approx_token_count(in_text),
            tokens_out=_approx_token_count(reply),
            tokens_cached=0,
            provider_request_id=f"mock_{uuid4().hex[:12]}",
            estimated=False,
            provider=self.name,
            model=f"mock-{req.model_alias}",
        )

    async def stream(self, req: LLMRequest) -> AsyncGenerator[LLMChunk, None]:
        """Yield incremental chunks, handling cancellation and mid-stream faults."""
        self.call_count += 1
        if self._fail_before_response:
            raise RetryableProviderError("Mock primary stream failed before first chunk.")

        reply = self._synthesize_text(req)
        in_text = req.system_prompt + "\n" + "\n".join(m.content for m in req.messages)
        tokens_in = _approx_token_count(in_text)
        tokens_out = _approx_token_count(reply)
        req_id = f"mock_{uuid4().hex[:12]}"
        words = reply.split(" ")

        completed = False
        try:
            for idx, word in enumerate(words):
                if self._fail_after_n_chunks is not None and idx >= self._fail_after_n_chunks:
                    raise RetryableProviderError("Simulated mid-stream provider failure.")
                if self._chunk_delay_seconds > 0:
                    await asyncio.sleep(self._chunk_delay_seconds)
                suffix = " " if idx < len(words) - 1 else ""
                yield LLMChunk(
                    delta=word + suffix,
                    done=False,
                    provider=self.name,
                    model=f"mock-{req.model_alias}",
                    provider_request_id=req_id,
                )

            completed = True
            yield LLMChunk(
                delta="",
                done=True,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                tokens_cached=0,
                provider_request_id=req_id,
                estimated=False,
                provider=self.name,
                model=f"mock-{req.model_alias}",
            )
        except asyncio.CancelledError:
            self.cancelled_count += 1
            if self._on_cancel is not None:
                self._on_cancel()
            raise
        finally:
            if not completed and self._on_cancel is not None:
                self.cancelled_count += 1
                self._on_cancel()

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """Return deterministic normalized 384-dim embeddings."""
        return deterministic_embed(texts)

    def count_tokens(self, text: str) -> int:
        """Estimate token count monotonically for offline planning."""
        return _approx_token_count(text)
