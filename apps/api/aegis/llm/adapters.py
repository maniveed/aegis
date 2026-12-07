"""Real external LLM adapters for Ollama, Google Gemini (google-genai), and OpenAI APIs."""

import json
from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import httpx
from google import genai
from google.genai import types as genai_types

from aegis.llm.embeddings import EMBEDDING_DIM
from aegis.llm.types import (
    LLMChunk,
    LLMRequest,
    LLMResponse,
    ProviderCapabilities,
    ProviderError,
    RetryableProviderError,
)


def _approx_tokens(text: str) -> int:
    stripped = text.strip()
    if not stripped:
        return 0
    return max(1, (len(stripped.split()) * 4 + 2) // 3)


def _flatten_prompt(req: LLMRequest) -> str:
    return "\n\n".join(f"[{m.role.upper()}]\n{m.content}" for m in req.messages)


class OllamaProvider:
    """Async adapter calling an Ollama HTTP endpoint (/api/chat, /api/embed)."""

    name = "ollama"
    capabilities = ProviderCapabilities(
        streaming=True,
        embeddings=True,
        max_context_tokens=32768,
        cost_tier="low",
    )

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        timeout_seconds: float = 30.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout = timeout_seconds
        self._client = http_client

    def _get_messages_payload(self, req: LLMRequest) -> list[dict[str, str]]:
        messages: list[dict[str, str]] = []
        if req.system_prompt:
            messages.append({"role": "system", "content": req.system_prompt})
        messages.extend({"role": m.role, "content": m.content} for m in req.messages)
        return messages

    async def complete(self, req: LLMRequest) -> LLMResponse:
        """Execute non-streaming chat completion via Ollama /api/chat."""
        payload = {
            "model": self._model,
            "messages": self._get_messages_payload(req),
            "stream": False,
            "options": {"temperature": req.temperature, "num_predict": req.max_tokens},
        }
        try:
            if self._client is not None:
                resp = await self._client.post(f"{self._base_url}/api/chat", json=payload)
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(f"{self._base_url}/api/chat", json=payload)
        except httpx.HTTPError as exc:
            raise RetryableProviderError("Ollama request failed.") from exc

        if resp.status_code >= 500 or resp.status_code == 429:
            raise RetryableProviderError(f"Ollama returned retryable status {resp.status_code}.")
        if resp.status_code >= 400:
            raise ProviderError(f"Ollama rejected request ({resp.status_code}).")

        data = resp.json()
        text = str(data.get("message", {}).get("content", ""))
        raw_in = data.get("prompt_eval_count")
        raw_out = data.get("eval_count")
        estimated = not (isinstance(raw_in, int) and isinstance(raw_out, int))
        tokens_in = (
            raw_in
            if isinstance(raw_in, int)
            else _approx_tokens(req.system_prompt + _flatten_prompt(req))
        )
        tokens_out = raw_out if isinstance(raw_out, int) else _approx_tokens(text)
        return LLMResponse(
            text=text,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            tokens_cached=0,
            provider_request_id=f"ollama_{uuid4().hex[:12]}",
            estimated=estimated,
            provider=self.name,
            model=self._model,
        )

    async def stream(self, req: LLMRequest) -> AsyncIterator[LLMChunk]:
        """Stream NDJSON token deltas from Ollama, closing the socket promptly on cancel."""
        payload = {
            "model": self._model,
            "messages": self._get_messages_payload(req),
            "stream": True,
            "options": {"temperature": req.temperature, "num_predict": req.max_tokens},
        }
        client = self._client or httpx.AsyncClient(timeout=self._timeout)
        owns_client = self._client is None
        req_id = f"ollama_{uuid4().hex[:12]}"
        tokens_in = _approx_tokens(req.system_prompt + _flatten_prompt(req))
        tokens_out = 0
        estimated = True

        try:
            async with client.stream("POST", f"{self._base_url}/api/chat", json=payload) as resp:
                if resp.status_code >= 500 or resp.status_code == 429:
                    raise RetryableProviderError(f"Ollama stream status {resp.status_code}.")
                if resp.status_code >= 400:
                    raise ProviderError(f"Ollama stream rejected ({resp.status_code}).")
                async for line in resp.aiter_lines():
                    if not line.strip():
                        continue
                    chunk_json = json.loads(line)
                    delta = str(chunk_json.get("message", {}).get("content", ""))
                    done = bool(chunk_json.get("done", False))
                    if isinstance(chunk_json.get("prompt_eval_count"), int) and isinstance(
                        chunk_json.get("eval_count"), int
                    ):
                        tokens_in = int(chunk_json["prompt_eval_count"])
                        tokens_out = int(chunk_json["eval_count"])
                        estimated = False
                    elif delta:
                        tokens_out += _approx_tokens(delta)
                    yield LLMChunk(
                        delta=delta,
                        done=done,
                        tokens_in=tokens_in if done else 0,
                        tokens_out=tokens_out if done else 0,
                        tokens_cached=0,
                        provider_request_id=req_id,
                        estimated=estimated,
                        provider=self.name,
                        model=self._model,
                    )
        except httpx.HTTPError as exc:
            raise RetryableProviderError("Ollama streaming transport error.") from exc
        finally:
            if owns_client:
                await client.aclose()

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """Call Ollama /api/embed to compute dense text embeddings."""
        payload = {"model": self._model, "input": texts}
        try:
            if self._client is not None:
                resp = await self._client.post(f"{self._base_url}/api/embed", json=payload)
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(f"{self._base_url}/api/embed", json=payload)
        except httpx.HTTPError as exc:
            raise RetryableProviderError("Ollama embed request failed.") from exc

        if resp.status_code >= 400:
            raise RetryableProviderError(f"Ollama embed failed ({resp.status_code}).")
        raw = resp.json().get("embeddings", [])
        return [[float(v) for v in vec] for vec in raw]

    def count_tokens(self, text: str) -> int:
        """Estimate token counts for Ollama models."""
        return _approx_tokens(text)


class GeminiProvider:
    """Google Gemini adapter using the official google-genai >= 3.5 Interactions SDK."""

    name = "gemini"
    capabilities = ProviderCapabilities(
        streaming=True,
        embeddings=True,
        max_context_tokens=1_000_000,
        cost_tier="medium",
    )

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "gemini-4-hydrogen",
        embedding_model: str = "gemini-embedding-001",
        client: genai.Client | None = None,
    ) -> None:
        if not api_key and client is None:
            raise ValueError("GeminiProvider requires an API key or injected genai.Client.")
        self._model = model
        self._embedding_model = embedding_model
        self._client = client or genai.Client(api_key=api_key)

    async def complete(self, req: LLMRequest) -> LLMResponse:
        """Invoke google-genai client.aio.interactions.create cleanly."""
        try:
            interaction = await self._client.aio.interactions.create(
                model=self._model,
                input=_flatten_prompt(req),
                system_instruction=req.system_prompt or None,
                generation_config={
                    "temperature": req.temperature,
                    "max_output_tokens": req.max_tokens,
                },
                stream=False,
            )
        except Exception as exc:
            raise RetryableProviderError(
                f"Gemini interaction failed: {type(exc).__name__}"
            ) from exc

        text = str(getattr(interaction, "output_text", "") or "")
        usage = getattr(interaction, "usage", None)
        tokens_in = int(
            getattr(usage, "total_input_tokens", 0) or _approx_tokens(_flatten_prompt(req))
        )
        tokens_out = int(getattr(usage, "total_output_tokens", 0) or _approx_tokens(text))
        tokens_cached = int(getattr(usage, "total_cached_tokens", 0) or 0)
        estimated = usage is None
        return LLMResponse(
            text=text,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            tokens_cached=tokens_cached,
            provider_request_id=str(getattr(interaction, "id", f"gem_{uuid4().hex[:12]}")),
            estimated=estimated,
            provider=self.name,
            model=self._model,
        )

    async def stream(self, req: LLMRequest) -> AsyncIterator[LLMChunk]:
        """Stream step.delta events via client.aio.interactions.create(..., stream=True)."""
        try:
            stream_obj: Any = await self._client.aio.interactions.create(
                model=self._model,
                input=_flatten_prompt(req),
                system_instruction=req.system_prompt or None,
                generation_config={
                    "temperature": req.temperature,
                    "max_output_tokens": req.max_tokens,
                },
                stream=True,
            )
        except Exception as exc:
            raise RetryableProviderError(
                f"Gemini stream start failed: {type(exc).__name__}"
            ) from exc

        req_id = f"gem_{uuid4().hex[:12]}"
        try:
            async for event in stream_obj:
                ev_type = getattr(event, "event_type", "")
                if ev_type == "step.delta":
                    delta_obj = getattr(event, "delta", None)
                    if getattr(delta_obj, "type", "") == "text":
                        delta_text = str(getattr(delta_obj, "text", "") or "")
                        if delta_text:
                            yield LLMChunk(
                                delta=delta_text,
                                done=False,
                                provider_request_id=req_id,
                                provider=self.name,
                                model=self._model,
                            )
                elif ev_type == "interaction.completed":
                    inter = getattr(event, "interaction", None)
                    usage = getattr(inter, "usage", None)
                    yield LLMChunk(
                        delta="",
                        done=True,
                        tokens_in=int(getattr(usage, "total_input_tokens", 0) or 0),
                        tokens_out=int(getattr(usage, "total_output_tokens", 0) or 0),
                        tokens_cached=int(getattr(usage, "total_cached_tokens", 0) or 0),
                        provider_request_id=str(getattr(inter, "id", req_id) or req_id),
                        estimated=usage is None,
                        provider=self.name,
                        model=self._model,
                    )
        finally:
            aclose_fn = getattr(stream_obj, "aclose", None)
            if callable(aclose_fn):
                await aclose_fn()

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """Embed text using gemini-embedding-001 aligned to EMBEDDING_DIM."""
        try:
            resp = await self._client.aio.models.embed_content(
                model=self._embedding_model,
                contents=list(texts),
                config=genai_types.EmbedContentConfig(output_dimensionality=EMBEDDING_DIM),
            )
        except Exception as exc:
            raise RetryableProviderError(f"Gemini embed failed: {type(exc).__name__}") from exc
        result: list[list[float]] = []
        for emb in resp.embeddings or []:
            values = getattr(emb, "values", None) or []
            result.append([float(v) for v in values])
        return result

    def count_tokens(self, text: str) -> int:
        """Estimate token count for pre-flight budget estimation."""
        return _approx_tokens(text)


class OpenAICompatibleProvider:
    """Generic HTTP adapter for OpenAI-compatible /v1/chat/completions endpoints."""

    name = "openai"
    capabilities = ProviderCapabilities(
        streaming=True,
        embeddings=True,
        max_context_tokens=128000,
        cost_tier="high",
    )

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str = "gpt-4o-mini",
        timeout_seconds: float = 30.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._model = model
        self._timeout = timeout_seconds
        self._client = http_client

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }

    def _messages(self, req: LLMRequest) -> list[dict[str, str]]:
        msgs: list[dict[str, str]] = []
        if req.system_prompt:
            msgs.append({"role": "system", "content": req.system_prompt})
        msgs.extend({"role": m.role, "content": m.content} for m in req.messages)
        return msgs

    async def complete(self, req: LLMRequest) -> LLMResponse:
        """Call OpenAI-compatible chat/completions in non-streaming mode."""
        payload = {
            "model": self._model,
            "messages": self._messages(req),
            "max_tokens": req.max_tokens,
            "temperature": req.temperature,
            "stream": False,
        }
        try:
            if self._client is not None:
                resp = await self._client.post(
                    f"{self._base_url}/v1/chat/completions",
                    headers=self._headers(),
                    json=payload,
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(
                        f"{self._base_url}/v1/chat/completions",
                        headers=self._headers(),
                        json=payload,
                    )
        except httpx.HTTPError as exc:
            raise RetryableProviderError("OpenAI-compatible upstream transport error.") from exc

        if resp.status_code >= 500 or resp.status_code == 429:
            raise RetryableProviderError(f"OpenAI upstream retryable status {resp.status_code}.")
        if resp.status_code >= 400:
            raise ProviderError(f"OpenAI upstream rejected request ({resp.status_code}).")

        data = resp.json()
        choices = data.get("choices", [])
        text = str(choices[0].get("message", {}).get("content", "")) if choices else ""
        usage = data.get("usage", {})
        estimated = not isinstance(usage.get("prompt_tokens"), int)
        return LLMResponse(
            text=text,
            tokens_in=int(
                usage.get("prompt_tokens")
                or _approx_tokens(req.system_prompt + _flatten_prompt(req))
            ),
            tokens_out=int(usage.get("completion_tokens") or _approx_tokens(text)),
            tokens_cached=int(usage.get("prompt_tokens_details", {}).get("cached_tokens", 0) or 0),
            provider_request_id=str(data.get("id", f"oai_{uuid4().hex[:12]}")),
            estimated=estimated,
            provider=self.name,
            model=self._model,
        )

    async def stream(self, req: LLMRequest) -> AsyncIterator[LLMChunk]:
        """Stream SSE deltas from /v1/chat/completions, aborting cleanly on client disconnect."""
        payload = {
            "model": self._model,
            "messages": self._messages(req),
            "max_tokens": req.max_tokens,
            "temperature": req.temperature,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        client = self._client or httpx.AsyncClient(timeout=self._timeout)
        owns_client = self._client is None
        req_id = f"oai_{uuid4().hex[:12]}"
        tokens_in = _approx_tokens(req.system_prompt + _flatten_prompt(req))
        tokens_out = 0
        tokens_cached = 0
        estimated = True

        try:
            async with client.stream(
                "POST",
                f"{self._base_url}/v1/chat/completions",
                headers=self._headers(),
                json=payload,
            ) as resp:
                if resp.status_code >= 500 or resp.status_code == 429:
                    raise RetryableProviderError(f"OpenAI stream status {resp.status_code}.")
                if resp.status_code >= 400:
                    raise ProviderError(f"OpenAI stream rejected ({resp.status_code}).")
                async for line in resp.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        yield LLMChunk(
                            delta="",
                            done=True,
                            tokens_in=tokens_in,
                            tokens_out=tokens_out,
                            tokens_cached=tokens_cached,
                            provider_request_id=req_id,
                            estimated=estimated,
                            provider=self.name,
                            model=self._model,
                        )
                        return
                    parsed = json.loads(data_str)
                    req_id = str(parsed.get("id") or req_id)
                    usage = parsed.get("usage")
                    if isinstance(usage, dict) and isinstance(usage.get("prompt_tokens"), int):
                        tokens_in = int(usage["prompt_tokens"])
                        tokens_out = int(usage.get("completion_tokens") or tokens_out)
                        estimated = False
                    choices = parsed.get("choices") or []
                    if choices:
                        delta = str(choices[0].get("delta", {}).get("content") or "")
                        if delta:
                            tokens_out += _approx_tokens(delta)
                            yield LLMChunk(
                                delta=delta,
                                done=False,
                                provider_request_id=req_id,
                                provider=self.name,
                                model=self._model,
                            )
        except httpx.HTTPError as exc:
            raise RetryableProviderError("OpenAI streaming transport error.") from exc
        finally:
            if owns_client:
                await client.aclose()

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """Compute embeddings via /v1/embeddings."""
        payload = {"model": "text-embedding-3-small", "input": texts, "dimensions": EMBEDDING_DIM}
        try:
            if self._client is not None:
                resp = await self._client.post(
                    f"{self._base_url}/v1/embeddings",
                    headers=self._headers(),
                    json=payload,
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(
                        f"{self._base_url}/v1/embeddings",
                        headers=self._headers(),
                        json=payload,
                    )
        except httpx.HTTPError as exc:
            raise RetryableProviderError("OpenAI embed failed.") from exc

        if resp.status_code >= 400:
            raise RetryableProviderError(f"OpenAI embed status {resp.status_code}.")
        data = resp.json().get("data", [])
        return [[float(v) for v in row["embedding"]] for row in data]

    def count_tokens(self, text: str) -> int:
        """Estimate token counts cleanly."""
        return _approx_tokens(text)
