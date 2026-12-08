"""Shared LLM provider types, capabilities, errors, and Protocol interface."""

from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Literal, Protocol


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    """Declared feature and resource profile for an LLM provider backend."""

    streaming: bool
    embeddings: bool
    max_context_tokens: int
    cost_tier: Literal["low", "medium", "high"] = "low"


@dataclass(frozen=True, slots=True)
class LLMMessage:
    """Single role-annotated message passed to a model provider."""

    role: Literal["system", "user", "assistant"]
    content: str


@dataclass(frozen=True, slots=True)
class LLMRequest:
    """Normalized model invocation payload assembled cleanly by PromptBuilder."""

    messages: tuple[LLMMessage, ...]
    system_prompt: str
    model_alias: str = "fast"
    max_tokens: int = 1024
    temperature: float = 0.2
    request_id: str | None = None
    mock_behavior: Literal["echo", "scripted", "vulnerable"] | None = None
    stream: bool = False
    citations_hint: tuple[dict[str, object], ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class LLMResponse:
    """Normalized non-streaming LLM completion result paired with usage counters."""

    text: str
    tokens_in: int
    tokens_out: int
    tokens_cached: int
    provider_request_id: str
    estimated: bool
    provider: str
    model: str
    fallback_used: bool = False


@dataclass(frozen=True, slots=True)
class LLMChunk:
    """Single streamed token delta or terminal usage summary emitted by a provider."""

    delta: str
    done: bool = False
    tokens_in: int = 0
    tokens_out: int = 0
    tokens_cached: int = 0
    provider_request_id: str | None = None
    estimated: bool = False
    provider: str = ""
    model: str = ""
    fallback_used: bool = False


@dataclass(frozen=True, slots=True)
class EmbeddingResult:
    """Normalized embedding vectors paired with token consumption metadata."""

    vectors: list[list[float]]
    tokens_in: int
    provider: str
    model: str
    estimated: bool = False


class ProviderError(Exception):
    """Base error raised when an upstream LLM call fails."""


class RetryableProviderError(ProviderError):
    """Transient timeout, network, or 5xx failure eligible for retry/fallback."""


class AllProvidersUnavailableError(ProviderError):
    """Raised when every candidate provider fails or has an open circuit breaker."""


class LLMProvider(Protocol):
    """Uniform protocol implemented by Mock, Ollama, Gemini, and OpenAI-compatible adapters."""

    name: str
    capabilities: ProviderCapabilities

    async def complete(self, req: LLMRequest) -> LLMResponse:
        """Execute a full non-streaming model completion."""

    def stream(self, req: LLMRequest) -> AsyncIterator[LLMChunk]:
        """Yield incremental text deltas followed by a terminal usage summary chunk."""

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """Generate normalized embedding vectors aligned to the shared vector space."""

    def count_tokens(self, text: str) -> int:
        """Return token count (may estimate without network overhead)."""
