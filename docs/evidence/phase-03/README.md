# Phase 03 Evidence — LLM Gateway, RAG & Documents

## Verified on Local & GitHub Actions (`ubuntu-latest`)

All Phase 03 requirements and "Done when" checks were verified against real PostgreSQL 16 + `pgvector` (`pgvector/pgvector:pg16`), Redis 7 (`redis:7-alpine`), Keycloak 26, and Docker Compose in GitHub Actions run [`47771284447`](https://github.com/maniveed/aegis/actions/runs/47771284447) (commit `f39e3b0`):

1. **LLM Provider Abstraction & Resilient Router (`apps/api/aegis/llm/`)**:
   - Defined `LLMProvider` Protocol (`complete`, `stream`, `embed`, `count_tokens`, `capabilities`) with four implementations:
     - `MockLLMProvider` (`echo`, `scripted`, and `vulnerable` modes, with `fail_before_response`, `fail_after_n_chunks`, and `on_cancel` instrumentation; `vulnerable` mode blocked when `env == "prod"`).
     - `GeminiProvider` (`google-genai==3.7.0` `aio.interactions.create` + `aio.models.embed_content` targeting 384 dimensions).
     - `OllamaProvider` & `OpenAICompatibleProvider` (`httpx` async adapters + SSE/NDJSON streaming).
   - `LLMRouter` implements policy-based model resolution, jittered exponential backoff within a `retry_budget`, `CircuitBreaker` state machine (`closed -> open -> half_open`), mid-stream primary failure failover (preserving partial prefix + completing cleanly on fallback with `fallback_used=True`), open-breaker fallback propagation, and upstream stream closure on consumer disconnect (`aclose()`).

2. **Pgvector, HNSW/FTS Hybrid Schema & Tenant-Forced Tables (`0004_rag_chat_and_canaries`)**:
   - Enabled `vector` extension (`pgvector`), extended `app.documents` (`filename`, `source_enc`) and `app.chunks` (`embedding VECTOR(384)` with HNSW cosine index, `tsv TSVECTOR` with GIN index, `quarantined BOOLEAN`), and created `app.messages`, `app.canaries`, and `app.ingest_jobs`.
   - All `9` `app.*` tables enforce `FORCE ROW LEVEL SECURITY` via `enable_tenant_rls` and composite `(tenant_id, parent_id)` foreign keys.
   - Offboarding crypto-shredding (`TenantKeyRepository.crypto_shred`) scrubs `embedding`, `tsv`, and `source_enc` alongside DEK material.

3. **Document Ingestion, Celery Broker Dispatch & Hybrid RRF Search (`apps/api/aegis/rag/`, `apps/worker/`)**:
   - `POST /v1/documents` supports both JSON documents (sync) and multipart uploads (`.txt`, `.md`, `.pdf`, `.docx`) with format/size limits, SHA-256 deduplication per tenant, overlap chunking, 384-dim embeddings, and opaque-ID-only Celery tasks (`aegis.ingest_document`) consumed under `aegis_app` + `FORCE RLS`.
   - `GET /v1/documents/{id}/status` returns ingestion job state (`404` across tenants).
   - `POST /v1/search` combines `tsvector` FTS and `pgvector` cosine similarity using Reciprocal Rank Fusion (RRF) inside `TenantContext`.

4. **Streaming RAG Chat, Spotlighting & Per-Tenant Canaries (`POST /v1/chat`, `GET /v1/conversations/{id}/messages`)**:
   - Implemented the 12-stage `PipelineRunner` (`stages 1-4, 8, 9, 12` active; `stages 5, 6, 7, 10, 11` pass-through stubs ready for Phases 04–07).
   - `PromptBuilder` wraps retrieved chunks in per-request random `<<<UNTRUSTED_CONTEXT_<nonce>>>>` delimiters and injects per-tenant canaries (`app.canaries`).
   - SSE `POST /v1/chat` emits `stage`, incremental `token`, and `done` (with `citations`, `fallback_used`, `conversation_id`, `message_id`), persists encrypted conversation messages, isolates Orbit vs. Vertex completely, and lets `vulnerable` mock mode demonstrate prompt-injection follow-through inside Orbit only.

5. **Verification Artifacts**:
   - CI & Prover terminal transcript: [ci-rag-chat-output.txt](./ci-rag-chat-output.txt) (`ruff` + `mypy --strict` across `84` files, `121` unit tests passed, `gitleaks` clean across workspace + `17` commits, `4/4` Testcontainers integration suites passed including `test_rag_and_chat.py`, `11/11` Prover checks passed, Compose `migrate` + `worker` + `api` + `postgres` + `redis` boot verified).
   - Prover JSON report (`9` `app.*` tables verified): [prover-report.json](./prover-report.json)
   - Prover HTML report: [prover-report.html](./prover-report.html)
   - Architecture decision record: [0004-llm-gateway-rag-and-ingestion-design.md](../../adr/0004-llm-gateway-rag-and-ingestion-design.md)

6. **Notes / Scope Boundaries**:
   - Local Windows WSL2 installation is pending a host reboot, so all container-backed checks (`Testcontainers`, Celery/Redis broker enqueue, Prover, Docker Compose) executed in GitHub Actions `ubuntu-latest`.
   - `GeminiProvider`, `OllamaProvider`, and `OpenAICompatibleProvider` were verified via mocked/HTTP-transport unit tests rather than live external provider endpoints or API keys.
   - Hybrid search embeddings use deterministic 384-dim vectors offline cleanly (`embedding_provider` optional when configured).
