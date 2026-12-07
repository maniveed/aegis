# ADR-0004: LLM Gateway Abstraction, Hybrid pgvector/FTS RAG, and Celery Tenant Ingestion

- **Status**: Accepted
- **Date**: 2026-12-07
- **Phase**: Phase 03 — LLM gateway, RAG & documents

## Context

Phase 03 introduces multi-provider LLM routing (`Mock`, `Ollama`, `Gemini`, `OpenAI-compatible`), document upload (`.txt`, `.md`, `.pdf`, `.docx`), background ingestion via Celery, hybrid retrieval (vector + full-text), per-tenant canaries, and the 12-stage `/v1/chat` request pipeline while preserving every Phase 02 isolation invariant.

## Decisions

1. **Standardized 384-Dimensional Embedding Column (`VECTOR(384)`)**:
   - `app.chunks.embedding` uses fixed `VECTOR(384)` with a `pgvector` HNSW cosine index (`vector_cosine_ops`) alongside a `TSVECTOR` column (`app.chunks.tsv`) indexed with GIN.
   - A deterministic zero-key local embedder (`deterministic_embed`, L2-normalized 384-dim) handles offline dev, unit tests, and CI, while external providers (e.g., `GeminiProvider` via `gemini-embedding-001` with `output_dimensionality=384`) map into the same 384-dim space.
   - As documented in Blueprint Section 2.4, vector embeddings and FTS stems remain searchable per tenant behind PostgreSQL `FORCE RLS` + storage encryption and are cleared when a tenant is crypto-shredded.

2. **Ciphertext-Only Broker Payloads for Celery Ingestion**:
   - Uploaded documents store encrypted source bytes in `app.documents.source_enc` (using the tenant's active DEK and row AAD) inside the API transaction.
   - Only `(tenant_id, document_id, job_id)` identifiers cross the Redis Celery broker — zero document plaintext or file contents are sent through Redis.
   - The Celery worker opens an `aegis_app` transaction via `tenant_session_scope`, decrypts `source_enc`, parses and chunks the text, writes encrypted `chunks.text_enc` plus `embedding`/`tsv`, wipes `source_enc`, and marks `app.ingest_jobs.status = 'completed'`.

3. **Backwards-Compatible Document Endpoint & Uniform Error Semantics**:
   - `POST /v1/documents` accepts both JSON (`CreateDocumentRequest`, synchronous `201 Created`) and `multipart/form-data` uploads (`.txt`, `.md`, `.pdf`, `.docx`, SHA-256 per-tenant deduplication, queued Celery ingestion returning `202 Accepted`), paired with `GET /v1/documents/{id}/status`.
   - JSON `/v1/documents` also indexes chunks and embeddings synchronously under the same chunker/embedder path so Phase 02 seed/Prover behavior stays intact.

4. **Gemini SDK Alignment (`google-genai >= 3.5.0`)**:
   - `GeminiProvider` uses the official `google-genai` `Client().aio` Interactions API (`gemini-4-hydrogen` default) with `system_instruction`, `stream=True` (`step.delta` + `interaction.completed`), and `models.embed_content` (`gemini-embedding-001`).

## Consequences

- Every new tenant table (`app.messages`, `app.canaries`, `app.ingest_jobs`) enforces `FORCE ROW LEVEL SECURITY` via `enable_tenant_rls` and composite tenant FKs, verified by the Phase 02 Isolation Prover.
- Upstream LLM HTTP/SDK streams cancel promptly when SSE clients disconnect, and circuit breakers trip on failed primary streams so subsequent or fallback calls recover without cascading hangs.
