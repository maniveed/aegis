"""Deterministic normalized embeddings for zero-key offline RAG development and CI."""

import hashlib
import math
import re
from collections.abc import Sequence

EMBEDDING_DIM = 384
_WORD_RE = re.compile(r"[a-z0-9_]{2,}")


def _hash_feature(feature: str, dim: int) -> tuple[int, float]:
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    raw = int.from_bytes(digest, "big")
    bucket = raw % dim
    sign = 1.0 if ((raw >> 63) & 1) == 0 else -1.0
    return bucket, sign


def deterministic_embed(
    texts: Sequence[str],
    *,
    dim: int = EMBEDDING_DIM,
) -> list[list[float]]:
    """Compute L2-normalized 384-dim feature-hashed embeddings without external APIs."""
    vectors: list[list[float]] = []
    for text in texts:
        vec = [0.0] * dim
        normalized = text.lower().strip()
        words = _WORD_RE.findall(normalized)
        for token in words:
            bucket, sign = _hash_feature(f"w:{token}", dim)
            vec[bucket] += sign * 2.0
            if len(token) >= 4:
                for i in range(len(token) - 2):
                    tri = token[i : i + 3]
                    tb, ts = _hash_feature(f"t:{tri}", dim)
                    vec[tb] += ts * 0.5
        for idx in range(max(0, len(words) - 1)):
            bg_b, bg_s = _hash_feature(f"b:{words[idx]}_{words[idx + 1]}", dim)
            vec[bg_b] += bg_s * 1.5

        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            vec[0] = 1.0
            vectors.append(vec)
        else:
            vectors.append([v / norm for v in vec])
    return vectors
