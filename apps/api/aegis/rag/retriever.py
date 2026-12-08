"""Tenant-scoped hybrid retrieval merging pgvector cosine distance and FTS via RRF."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.crypto import KeyProvider, decrypt_column
from aegis.core.tenancy import require_tenant_id
from aegis.db.models import Chunk, Document
from aegis.db.repositories import TenantKeyRepository
from aegis.llm.router import LLMRouter
from aegis.llm.types import EmbeddingResult


@dataclass(frozen=True, slots=True)
class RetrievedChunk:
    """Decrypted tenant chunk annotated with fused RRF relevance rank."""

    document_id: UUID
    document_title: str
    chunk_id: UUID
    chunk_index: int
    rrf_score: float
    text: str

    def to_citation(self, index: int) -> dict[str, object]:
        """Serialize non-secret citation metadata for chat responses and persistence."""
        return {
            "index": index,
            "document_id": str(self.document_id),
            "document_title": self.document_title,
            "chunk_id": str(self.chunk_id),
            "chunk_index": self.chunk_index,
            "score": round(self.rrf_score, 6),
        }


async def hybrid_retrieve_with_usage(
    session: AsyncSession,
    key_provider: KeyProvider,
    router: LLMRouter,
    *,
    query: str,
    top_k: int = 6,
    rrf_k: int = 60,
) -> tuple[list[RetrievedChunk], EmbeddingResult | None]:
    """Run vector similarity + FTS inside FORCE RLS and return hits alongside embed usage."""
    tenant_id = require_tenant_id()
    cleaned_query = query.strip()
    if not cleaned_query or top_k <= 0:
        return [], None

    embed_res = await router.embed_with_usage([cleaned_query])
    query_vec = embed_res.vectors[0]
    candidate_limit = max(top_k * 3, 15)

    # Expand HNSW candidate beam locally for strong post-RLS recall when supported.
    try:
        async with session.begin_nested():
            await session.execute(text("SET LOCAL hnsw.ef_search = 100"))
    except DBAPIError:
        pass

    vector_stmt = (
        select(
            Chunk.id,
            Chunk.document_id,
            Chunk.chunk_index,
            Chunk.key_version,
            Chunk.text_enc,
            Document.title,
        )
        .join(
            Document,
            (Document.tenant_id == Chunk.tenant_id) & (Document.id == Chunk.document_id),
        )
        .where(
            Chunk.tenant_id == tenant_id,
            Chunk.quarantined.is_(False),
            Chunk.embedding.is_not(None),
        )
        .order_by(Chunk.embedding.cosine_distance(query_vec))
        .limit(candidate_limit)
    )
    vector_rows = (await session.execute(vector_stmt)).all()

    tsq = func.plainto_tsquery("english", cleaned_query)
    fts_stmt = (
        select(
            Chunk.id,
            Chunk.document_id,
            Chunk.chunk_index,
            Chunk.key_version,
            Chunk.text_enc,
            Document.title,
        )
        .join(
            Document,
            (Document.tenant_id == Chunk.tenant_id) & (Document.id == Chunk.document_id),
        )
        .where(
            Chunk.tenant_id == tenant_id,
            Chunk.quarantined.is_(False),
            Chunk.tsv.op("@@")(tsq),
        )
        .order_by(func.ts_rank_cd(Chunk.tsv, tsq).desc())
        .limit(candidate_limit)
    )
    fts_rows = (await session.execute(fts_stmt)).all()

    rrf_scores: dict[UUID, float] = {}
    row_lookup: dict[UUID, tuple[UUID, UUID, int, int, bytes, str]] = {}

    for rank_list in (vector_rows, fts_rows):
        for rank_idx, row in enumerate(rank_list, start=1):
            chunk_id = row.id if isinstance(row.id, UUID) else UUID(str(row.id))
            doc_id = (
                row.document_id if isinstance(row.document_id, UUID) else UUID(str(row.document_id))
            )
            rrf_scores[chunk_id] = rrf_scores.get(chunk_id, 0.0) + (1.0 / (rrf_k + rank_idx))
            if chunk_id not in row_lookup:
                row_lookup[chunk_id] = (
                    chunk_id,
                    doc_id,
                    int(row.chunk_index),
                    int(row.key_version),
                    bytes(row.text_enc),
                    str(row.title),
                )

    ranked_ids = sorted(rrf_scores.keys(), key=lambda cid: rrf_scores[cid], reverse=True)[:top_k]
    dek_cache: dict[int, bytes] = {}
    results: list[RetrievedChunk] = []

    for chunk_id in ranked_ids:
        _, doc_id, chunk_index, key_version, text_enc, doc_title = row_lookup[chunk_id]
        dek = dek_cache.get(key_version)
        if dek is None:
            dek = await TenantKeyRepository.get_dek_for_version(
                session,
                key_provider,
                key_version,
            )
            dek_cache[key_version] = dek
        plaintext = decrypt_column(
            raw_dek=dek,
            ciphertext=text_enc,
            tenant_id=tenant_id,
            table="chunks",
            column="text_enc",
            row_id=chunk_id,
        ).decode("utf-8")
        results.append(
            RetrievedChunk(
                document_id=doc_id,
                document_title=doc_title,
                chunk_id=chunk_id,
                chunk_index=chunk_index,
                rrf_score=rrf_scores[chunk_id],
                text=plaintext,
            )
        )

    return results, embed_res


async def hybrid_retrieve(
    session: AsyncSession,
    key_provider: KeyProvider,
    router: LLMRouter,
    *,
    query: str,
    top_k: int = 6,
    rrf_k: int = 60,
) -> list[RetrievedChunk]:
    """Run vector similarity + FTS inside FORCE RLS and fuse rankings via RRF."""
    hits, _ = await hybrid_retrieve_with_usage(
        session,
        key_provider,
        router,
        query=query,
        top_k=top_k,
        rrf_k=rrf_k,
    )
    return hits
