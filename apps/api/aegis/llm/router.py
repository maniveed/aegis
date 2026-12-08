"""Policy-driven LLM router with circuit breakers, jittered retries, fallback, and cancel."""

import asyncio
import random
import time
from collections.abc import AsyncGenerator, Mapping, Sequence

from aegis.core.config import Settings
from aegis.core.metrics import MetricsRegistry
from aegis.core.telemetry import start_safe_span
from aegis.llm.adapters import GeminiProvider, OllamaProvider, OpenAICompatibleProvider
from aegis.llm.mock import MockLLMProvider
from aegis.llm.types import (
    AllProvidersUnavailableError,
    EmbeddingResult,
    LLMChunk,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    ProviderError,
)


class CircuitBreaker:
    """Sliding failure threshold breaker guarding degraded upstream LLM providers."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_seconds: float = 30.0,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_seconds = recovery_seconds
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        """Return 'closed', 'open', or 'half_open' reflecting live breaker health."""
        if self._opened_at is None:
            return "closed"
        elapsed = time.monotonic() - self._opened_at
        if elapsed >= self._recovery_seconds:
            return "half_open"
        return "open"

    def allow_request(self) -> bool:
        """Return True unless the breaker is currently tripped inside cooldown."""
        return self.state != "open"

    def record_success(self) -> None:
        """Reset failure counters after a successful upstream call."""
        self._consecutive_failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        """Increment failure counter and open circuit if threshold is reached."""
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._failure_threshold:
            self._opened_at = time.monotonic()


class LLMRouter:
    """Routes chat and embedding calls across providers with breaker, retry, and fallback."""

    def __init__(
        self,
        *,
        providers: Mapping[str, LLMProvider],
        default_provider: str = "mock",
        fallback_provider: str | None = None,
        timeout_seconds: float = 30.0,
        max_attempts_per_provider: int = 2,
        retry_budget: int = 10,
        circuit_failure_threshold: int = 3,
        circuit_recovery_seconds: float = 30.0,
        base_backoff_seconds: float = 0.05,
    ) -> None:
        if not providers:
            raise ValueError("LLMRouter requires at least one configured LLMProvider.")
        self._providers = dict(providers)
        self._default_provider = default_provider
        self._fallback_provider = fallback_provider
        self._timeout = timeout_seconds
        self._max_attempts = max_attempts_per_provider
        self._retry_budget = retry_budget
        self._base_backoff = base_backoff_seconds
        self._breakers: dict[str, CircuitBreaker] = {
            name: CircuitBreaker(
                failure_threshold=circuit_failure_threshold,
                recovery_seconds=circuit_recovery_seconds,
            )
            for name in providers
        }
        self._metrics: MetricsRegistry | None = None

    def attach_metrics(self, metrics: MetricsRegistry) -> None:
        """Bind application MetricsRegistry and publish initial closed breaker states."""
        self._metrics = metrics
        for prov_name, brk in self._breakers.items():
            metrics.record_breaker_state(provider=prov_name, state_name=brk.state)

    def get_breaker(self, provider_name: str) -> CircuitBreaker:
        """Expose breaker state for inspection in tests and telemetry."""
        return self._breakers[provider_name]

    def preferred_primary(
        self,
        *,
        tenant_plan: str = "standard",
        model_alias: str = "fast",
    ) -> str:
        """Return the policy-preferred primary provider name before breaker filtering."""
        if model_alias == "mock" and "mock" in self._providers:
            return "mock"
        if model_alias == "local" and "ollama" in self._providers:
            return "ollama"
        if (
            tenant_plan == "enterprise"
            and model_alias == "reasoning"
            and "gemini" in self._providers
        ):
            return "gemini"
        return self._default_provider

    def select_candidates(
        self,
        *,
        tenant_plan: str = "standard",
        model_alias: str = "fast",
    ) -> list[str]:
        """Order candidate providers by tenant plan, model alias, and availability."""
        ordered: list[str] = []
        primary = self.preferred_primary(tenant_plan=tenant_plan, model_alias=model_alias)

        for candidate in (primary, self._fallback_provider, *self._providers.keys()):
            if (
                candidate
                and candidate in self._providers
                and candidate not in ordered
                and self._breakers[candidate].allow_request()
            ):
                ordered.append(candidate)
        return ordered

    def _compute_backoff(self, attempt_index: int) -> float:
        jitter = random.uniform(0.5, 1.5)  # noqa: S311 - retry jitter only
        return float(self._base_backoff * (2**attempt_index) * jitter)

    async def complete(
        self,
        req: LLMRequest,
        *,
        tenant_plan: str = "standard",
    ) -> LLMResponse:
        """Execute complete() with bounded retries, timeouts, and automatic fallback."""
        preferred = self.preferred_primary(tenant_plan=tenant_plan, model_alias=req.model_alias)
        candidates = self.select_candidates(tenant_plan=tenant_plan, model_alias=req.model_alias)
        if not candidates:
            raise AllProvidersUnavailableError("All configured LLM providers have open breakers.")

        budget_remaining = self._retry_budget
        last_exc: Exception | None = None

        for name in candidates:
            provider = self._providers[name]
            breaker = self._breakers[name]
            used_fallback = name != preferred
            for attempt in range(self._max_attempts):
                with start_safe_span(
                    "llm.complete",
                    attributes={
                        "llm.provider": name,
                        "llm.model_alias": req.model_alias,
                        "llm.attempt": attempt + 1,
                        "llm.fallback": used_fallback,
                    },
                ) as span:
                    try:
                        response = await asyncio.wait_for(
                            provider.complete(req),
                            timeout=self._timeout,
                        )
                        breaker.record_success()
                        span.set_attribute("llm.model", response.model)
                        span.set_attribute("tokens.in", response.tokens_in)
                        span.set_attribute("tokens.out", response.tokens_out)
                        if self._metrics is not None:
                            outcome_lbl = "fallback" if used_fallback else "ok"
                            self._metrics.llm_provider_calls_total.labels(
                                provider=name,
                                outcome=outcome_lbl,
                            ).inc()
                            self._metrics.record_breaker_state(
                                provider=name,
                                state_name=breaker.state,
                            )
                        if used_fallback:
                            return LLMResponse(
                                text=response.text,
                                tokens_in=response.tokens_in,
                                tokens_out=response.tokens_out,
                                tokens_cached=response.tokens_cached,
                                provider_request_id=response.provider_request_id,
                                estimated=response.estimated,
                                provider=response.provider,
                                model=response.model,
                                fallback_used=True,
                            )
                        return response
                    except TimeoutError as exc:
                        last_exc = exc
                        breaker.record_failure()
                        span.set_attribute("error.type", "TimeoutError")
                    except ProviderError as exc:
                        last_exc = exc
                        breaker.record_failure()
                        span.set_attribute("error.type", type(exc).__name__)

                if self._metrics is not None:
                    self._metrics.llm_provider_calls_total.labels(
                        provider=name,
                        outcome="error",
                    ).inc()
                    self._metrics.record_breaker_state(provider=name, state_name=breaker.state)

                if attempt + 1 < self._max_attempts and budget_remaining > 0:
                    budget_remaining -= 1
                    await asyncio.sleep(self._compute_backoff(attempt))
                else:
                    break

        raise AllProvidersUnavailableError("All candidate providers failed.") from last_exc

    async def stream(
        self,
        req: LLMRequest,
        *,
        tenant_plan: str = "standard",
    ) -> AsyncGenerator[LLMChunk, None]:
        """Stream chunks, falling back mid-stream on primary kill and cancelling cleanly."""
        preferred = self.preferred_primary(tenant_plan=tenant_plan, model_alias=req.model_alias)
        candidates = self.select_candidates(tenant_plan=tenant_plan, model_alias=req.model_alias)
        if not candidates:
            raise AllProvidersUnavailableError("All configured LLM providers have open breakers.")

        budget_remaining = self._retry_budget
        last_exc: Exception | None = None

        for name in candidates:
            provider = self._providers[name]
            breaker = self._breakers[name]
            used_fallback = name != preferred

            for attempt in range(self._max_attempts):
                upstream = provider.stream(req)
                emitted_any = False
                completed_cleanly = False
                try:
                    async for chunk in upstream:
                        emitted_any = True
                        if used_fallback and not chunk.fallback_used:
                            chunk = LLMChunk(
                                delta=chunk.delta,
                                done=chunk.done,
                                tokens_in=chunk.tokens_in,
                                tokens_out=chunk.tokens_out,
                                tokens_cached=chunk.tokens_cached,
                                provider_request_id=chunk.provider_request_id,
                                estimated=chunk.estimated,
                                provider=chunk.provider,
                                model=chunk.model,
                                fallback_used=True,
                            )
                        yield chunk
                    breaker.record_success()
                    completed_cleanly = True
                    if self._metrics is not None:
                        outcome_lbl = "fallback" if used_fallback else "ok"
                        self._metrics.llm_provider_calls_total.labels(
                            provider=name,
                            outcome=outcome_lbl,
                        ).inc()
                        self._metrics.record_breaker_state(
                            provider=name,
                            state_name=breaker.state,
                        )
                    return
                except TimeoutError as exc:
                    last_exc = exc
                    breaker.record_failure()
                except ProviderError as exc:
                    last_exc = exc
                    breaker.record_failure()
                finally:
                    aclose_fn = getattr(upstream, "aclose", None)
                    if callable(aclose_fn):
                        await aclose_fn()

                if completed_cleanly:
                    return
                if self._metrics is not None:
                    self._metrics.llm_provider_calls_total.labels(
                        provider=name,
                        outcome="error",
                    ).inc()
                    self._metrics.record_breaker_state(provider=name, state_name=breaker.state)
                if not emitted_any and attempt + 1 < self._max_attempts and budget_remaining > 0:
                    budget_remaining -= 1
                    await asyncio.sleep(self._compute_backoff(attempt))
                    continue
                break

        raise AllProvidersUnavailableError(
            "All candidate streaming providers failed."
        ) from last_exc

    async def embed_with_usage(self, texts: Sequence[str]) -> EmbeddingResult:
        """Compute normalized embeddings along with token metering metadata."""
        provider = self._providers.get(self._default_provider)
        if provider is None or not provider.capabilities.embeddings:
            provider = next(
                (p for p in self._providers.values() if p.capabilities.embeddings),
                None,
            )
        if provider is None:
            raise AllProvidersUnavailableError("No embedding provider is registered.")
        text_list = list(texts)
        vectors = await asyncio.wait_for(provider.embed(text_list), timeout=self._timeout)
        tokens_in = sum(provider.count_tokens(text) for text in text_list)
        return EmbeddingResult(
            vectors=vectors,
            tokens_in=tokens_in,
            provider=provider.name,
            model=f"{provider.name}-embed",
            estimated=(provider.name != "mock"),
        )

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Compute normalized embeddings via the active embed-capable provider."""
        res = await self.embed_with_usage(texts)
        return res.vectors


def build_llm_router(settings: Settings) -> LLMRouter:
    """Construct the application LLMRouter and registered provider adapters from Settings."""
    providers: dict[str, LLMProvider] = {
        "mock": MockLLMProvider(mode=settings.mock_llm_mode),
    }

    if settings.llm_default_provider == "ollama" or settings.llm_fallback_provider == "ollama":
        providers["ollama"] = OllamaProvider(
            base_url=settings.ollama_base_url,
            model=settings.ollama_default_model,
            timeout_seconds=settings.llm_timeout_seconds,
        )

    if settings.gemini_api_key is not None:
        providers["gemini"] = GeminiProvider(
            api_key=settings.gemini_api_key.get_secret_value(),
            model=settings.gemini_default_model,
            embedding_model=settings.gemini_embedding_model,
        )

    if settings.openai_api_key is not None:
        providers["openai"] = OpenAICompatibleProvider(
            base_url=settings.openai_base_url,
            api_key=settings.openai_api_key.get_secret_value(),
            model=settings.openai_default_model,
            timeout_seconds=settings.llm_timeout_seconds,
        )

    default_provider = (
        settings.llm_default_provider if settings.llm_default_provider in providers else "mock"
    )
    fallback = (
        settings.llm_fallback_provider if settings.llm_fallback_provider in providers else None
    )

    return LLMRouter(
        providers=providers,
        default_provider=default_provider,
        fallback_provider=fallback,
        timeout_seconds=settings.llm_timeout_seconds,
        max_attempts_per_provider=settings.llm_retry_max_attempts,
        retry_budget=settings.llm_retry_budget,
        circuit_failure_threshold=settings.llm_circuit_failure_threshold,
        circuit_recovery_seconds=settings.llm_circuit_recovery_seconds,
    )
