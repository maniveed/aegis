"""Canonical spotlighted prompt assembly separating instructions from untrusted data."""

from collections.abc import Sequence
from dataclasses import dataclass

from aegis.guard.spotlight import (
    build_system_instructions,
    make_spotlight_nonce,
    wrap_untrusted_context,
)
from aegis.llm.types import LLMMessage
from aegis.rag.retriever import RetrievedChunk


@dataclass(frozen=True, slots=True)
class SpotlightedPrompt:
    """Assembled prompt parts ready for Stage 9 LLM invocation."""

    system_prompt: str
    messages: tuple[LLMMessage, ...]
    citations: tuple[dict[str, object], ...]


def build_rag_prompt(
    *,
    query: str,
    retrieved: Sequence[RetrievedChunk],
    history: Sequence[tuple[str, str]],
    system_canary: str | None = None,
    spotlight_enabled: bool = True,
) -> SpotlightedPrompt:
    """Build system instructions, planted canary, conversation turns, and spotlighted context."""
    nonce = make_spotlight_nonce()
    system_prompt = build_system_instructions(
        nonce=nonce,
        spotlight_enabled=spotlight_enabled,
        system_canary=system_canary,
    )

    assembled_messages: list[LLMMessage] = [
        LLMMessage(
            role="assistant" if role == "assistant" else "user",
            content=text,
        )
        for role, text in history
        if role in {"user", "assistant"}
    ]

    citations = tuple(item.to_citation(idx) for idx, item in enumerate(retrieved, start=1))
    blocks = [
        (
            f"[{idx}] (doc_id={item.document_id}, chunk_index={item.chunk_index}, "
            f'title="{item.document_title}"):\n{item.text}'
        )
        for idx, item in enumerate(retrieved, start=1)
    ]
    user_payload = wrap_untrusted_context(
        query=query,
        blocks=blocks,
        nonce=nonce,
        spotlight_enabled=spotlight_enabled,
    )

    assembled_messages.append(LLMMessage(role="user", content=user_payload))
    return SpotlightedPrompt(
        system_prompt=system_prompt,
        messages=tuple(assembled_messages),
        citations=citations,
    )
