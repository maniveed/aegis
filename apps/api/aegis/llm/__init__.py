"""LLM provider abstractions, adapters, deterministic embeddings, and policy router."""

from aegis.llm.adapters import GeminiProvider, OllamaProvider, OpenAICompatibleProvider
from aegis.llm.embeddings import EMBEDDING_DIM, deterministic_embed
from aegis.llm.mock import MockLLMProvider
from aegis.llm.router import CircuitBreaker, LLMRouter, build_llm_router
from aegis.llm.types import (
    AllProvidersUnavailableError,
    LLMChunk,
    LLMMessage,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    ProviderCapabilities,
    ProviderError,
    RetryableProviderError,
)

__all__ = [
    "EMBEDDING_DIM",
    "AllProvidersUnavailableError",
    "CircuitBreaker",
    "GeminiProvider",
    "LLMChunk",
    "LLMMessage",
    "LLMProvider",
    "LLMRequest",
    "LLMResponse",
    "LLMRouter",
    "MockLLMProvider",
    "OllamaProvider",
    "OpenAICompatibleProvider",
    "ProviderCapabilities",
    "ProviderError",
    "RetryableProviderError",
    "build_llm_router",
    "deterministic_embed",
]
