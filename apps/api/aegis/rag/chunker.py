"""Token-aware sliding window document chunking with configurable overlap."""


def chunk_text(
    text: str,
    *,
    max_tokens: int = 180,
    overlap_tokens: int = 30,
) -> list[str]:
    """Split document plaintext into overlapping token-bounded chunks preserving context."""
    cleaned = text.strip()
    if not cleaned:
        return []

    max_words = max(16, int((max_tokens * 3) / 4))
    overlap_words = max(0, min(max_words - 1, int((overlap_tokens * 3) / 4)))
    step = max(1, max_words - overlap_words)

    words = cleaned.split()
    if len(words) <= max_words:
        return [" ".join(words)]

    chunks: list[str] = []
    start = 0
    while start < len(words):
        window = words[start : start + max_words]
        chunks.append(" ".join(window))
        if start + max_words >= len(words):
            break
        start += step
    return chunks
