# ADR-0009: Rate Limiting (Lua Token Bucket + Fallback), WFQ Bulkheads, Merkle Audit & Request Hardening

- **Status**: Accepted
- **Date**: 2026-12-08
- **Phase**: 08 — Hardening, Rate Limits, Audit & Chaos

## Context

Phases 01–07 established database-enforced tenant isolation, OIDC + HMAC API-key auth, layered PII masking and guardrails, micro-USD ledger metering, and OpenTelemetry/Prometheus observability. Before red-teaming and load testing, AEGIS requires operational resilience under abusive tenants, Byzantine tamper detection over `app.audit_log`, idempotent mutating endpoints, and strict HTTP edge hardening.

## Decision

1. **Atomic Redis Lua Token Bucket + Automatic Per-Process Fallback (`apps/api/aegis/core/rate_limit.py`)**:
   - Requests per minute (RPM) and tokens per minute (TPM) across `(tenant_id, user_id, api_key_id)` are evaluated atomically via a Lua script in Redis keyed independently per scope and dimension.
   - When Redis raises `RedisError` or times out, traffic falls back transparently to a thread-safe per-process in-memory token bucket scaled to local limits (`limiter_fallback` mode), incrementing Prometheus fallback/rejection counters cleanly without failing open on RLS or authorization.

2. **Weighted Fair Queueing (WFQ) & Resource Bulkheads (`apps/api/aegis/llm/fair_queue.py`, `apps/api/aegis/api/v1/chat.py`)**:
   - Chat and LLM execution use a per-tenant virtual-time `WeightedFairScheduler` enforcing each tenant's configured `wfq_weight` and hard `concurrent_llm_limit` alongside separate `BulkheadPool` semaphores for **LLM calls**, **database sessions**, and **document ingestion**, preventing a 10x noisy-neighbor flood from starving lower-volume tenants.
   - Ingress dependency `_enforce_chat_ingress_limits` rejects `429` floods before reserving Postgres sessions or executing PII/RAG pipelines, backed by singleflight coalescing and short-TTL invalidatable caches (`ApiKeyAuthCache`, `RateLimiter._quota_cache`).

3. **Canonical Audit Hash Chain, Periodic Merkle Root Anchors & WORM Storage (`apps/api/aegis/audit/`)**:
   - `app.audit_log` rows chain strictly per tenant via `SHA-256(prev_hash || "|" || canonical_payload)`.
   - `aegis.audit.chain` verifies every tenant chain monotonically and names the exact first broken `(tenant_id, seq, id)` on any edit.
   - Every 5 minutes (and on demand), `aegis.anchor_audit_merkle` computes a deterministic binary SHA-256 Merkle root over all tenant `(tenant_id, head_seq, head_hash)` leaves, stores an append-only row in `platform.audit_merkle_anchors` (`REVOKE UPDATE, DELETE`), and writes the immutable manifest via `WormAnchorStore` (`S3ObjectLockWormStore` with `ObjectLockMode="COMPLIANCE"` when configured, or write-once local files via `LocalWormAnchorStore`).
   - Any anchor head mismatch against `app.audit_log` increments `aegis_audit_verify_failures_total` (firing `AuditLogVerificationFailed`) and fails `aegis audit verify` with non-zero exit status.

4. **Idempotency Keys, HTTP Security Headers, JSON Depth & Timeout Limits**:
   - Mutating `/v1/*` handlers support optional `Idempotency-Key` backed by `app.idempotency_records` (`FORCE ROW LEVEL SECURITY`), returning cached responses identically without duplicate side effects or charges, and rejecting mismatched request bodies with `409 CONFLICT`.
   - `SecurityHardeningMiddleware` applies strict CSP/framing/content-type/referrer headers, validates JSON depth (`max_json_depth`), configures explicit `CORSMiddleware` allow-lists, and enforces per-request deadlines.

## Consequences

- Noisy neighbors receive `429 RATE_LIMITED` with `Retry-After` while other tenants keep steady p99 latency under WFQ + bulkheads.
- Historical tampering or tail truncation in `app.audit_log` is cryptographically detected by both chain linkage verification and anchored Merkle roots.
- Multi-process deployments share Redis rate limits and idempotency records via Postgres while preserving single-process resilience under Redis outages.
