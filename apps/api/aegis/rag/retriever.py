"""Tenant-scoped hybrid retrieval merging pgvector cosine distance and FTS via RRF."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.config import get_settings
from aegis.core.crypto import KeyProvider, decrypt_column
from aegis.core.tenancy import require_tenant_id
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


_HYBRID_RRF_SQL = text(
    """
    WITH vec AS (
      SELECT c.id,
             ROW_NUMBER() OVER (ORDER BY c.embedding <=> CAST(:qvec AS vector)) AS r
      FROM app.chunks c
      WHERE c.tenant_id = :tid AND c.quarantined IS FALSE AND c.embedding IS NOT NULL
      ORDER BY c.embedding <=> CAST(:qvec AS vector)
      LIMIT :cand_limit
    ),
    fts AS (
      SELECT c.id,
             ROW_NUMBER() OVER (
               ORDER BY ts_rank_cd(c.tsv, plainto_tsquery('english', :qtxt)) DESC
             ) AS r
      FROM app.chunks c
      WHERE c.tenant_id = :tid AND c.quarantined IS FALSE
        AND c.tsv @@ plainto_tsquery('english', :qtxt)
      ORDER BY ts_rank_cd(c.tsv, plainto_tsquery('english', :qtxt)) DESC
      LIMIT :cand_limit
    ),
    fused AS (
      SELECT id, SUM(1.0 / (CAST(:rrf_k AS float8) + r)) AS rrf_score
      FROM (
        SELECT id, r FROM vec
        UNION ALL
        SELECT id, r FROM fts
      ) u
      GROUP BY id
      ORDER BY rrf_score DESC, id ASC
      LIMIT :top_k
    )
    SELECT c.id, c.document_id, c.chunk_index, c.key_version, c.text_enc, d.title, f.rrf_score
    FROM fused f
    JOIN app.chunks c ON c.tenant_id = :tid AND c.id = f.id
    JOIN app.documents d ON d.tenant_id = c.tenant_id AND d.id = c.document_id
    ORDER BY f.rrf_score DESC, c.id ASC
    """
)


async def _ensure_hnsw_ef_search(session: AsyncSession, ef_search: int) -> None:
    """Apply session-level pgvector hnsw.ef_search once per pooled DB connection."""
    conn = await session.connection()
    if conn.info.get("_aegis_hnsw_ef") == ef_search:
        return
    try:
        async with session.begin_nested():
            await session.execute(text(f"SET hnsw.ef_search = {int(ef_search)}"))
        conn.info["_aegis_hnsw_ef"] = ef_search
    except DBAPIError:
        pass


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

    ef_search = get_settings().rag_hnsw_ef_search
    await _ensure_hnsw_ef_search(session, ef_search)

    qvec_literal = "[" + ",".join(repr(float(x)) for x in query_vec) + "]"
    rows = (
        await session.execute(
            _HYBRID_RRF_SQL,
            {
                "tid": tenant_id,
                "qvec": qvec_literal,
                "qtxt": cleaned_query,
                "cand_limit": candidate_limit,
                "rrf_k": float(rrf_k),
                "top_k": top_k,
            },
        )
    ).all()

    dek_cache: dict[int, bytes] = {}
    results: list[RetrievedChunk] = []

    for row in rows:
        chunk_id = row.id if isinstance(row.id, UUID) else UUID(str(row.id))
        doc_id = (
            row.document_id if isinstance(row.document_id, UUID) else UUID(str(row.document_id))
        )
        key_version = int(row.key_version)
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
            ciphertext=bytes(row.text_enc),
            tenant_id=tenant_id,
            table="chunks",
            column="text_enc",
            row_id=chunk_id,
        ).decode("utf-8")
        results.append(
            RetrievedChunk(
                document_id=doc_id,
                document_title=str(row.title),
                chunk_id=chunk_id,
                chunk_index=int(row.chunk_index),
                rrf_score=float(row.rrf_score),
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
