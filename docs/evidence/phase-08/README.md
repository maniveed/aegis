# Phase 08 Evidence — Hardening, Rate Limits, Audit & Chaos

- **Tag**: `phase-08-done`
- **Implementation Commits**: `10b9f7a`, `79ffea1`, `30fb0ee`, `e776857`, `203083a`, `8318a1a`, `6700d30` (GitHub Actions CI run `48120221907`)
- **ADR**: [`docs/adr/0009-rate-limiting-wfq-merkle-audit-and-hardening.md`](../../adr/0009-rate-limiting-wfq-merkle-audit-and-hardening.md)
- **Threat Model**: [`docs/threat-model.md`](../../threat-model.md) (Threats T1–T14 mapped to enforcing modules & automated tests)

## Implemented Scope

- **Atomic Redis Lua Token-Bucket Limiter & Degraded Fallback (`apps/api/aegis/core/rate_limit.py`, `apps/api/aegis/api/v1/usage.py`, `apps/api/aegis/api/v1/chat.py`)**:
  - Multi-bucket Redis Lua script atomically debiting tenant, user, and API-key RPM & TPM counters with a `0.8s` timeout and thread-safe in-process fallback (`aegis_limiter_fallback_active` gauge), raising RFC 9457 `429 RATE_LIMITED` with `Retry-After` and `X-RateLimit-*` headers.
  - Per-tenant quota overrides stored in `app.tenant_rate_limits` (`FORCE ROW LEVEL SECURITY` via Migration `0009`), managed via `GET`/`PUT /v1/usage/rate-limits`, invalidated immediately on mutation, and enforced at `/v1/chat` ingress (`_enforce_chat_ingress_limits`) before opening Postgres transactions or running PII/RAG stages.
  - Singleflight coalescing and short-TTL (`2s`–`5s`) invalidatable caches in `ApiKeyAuthCache` (`apps/api/aegis/core/auth.py`) and `RateLimiter` prevent concurrent flood traffic from stampeding Postgres pools while still enforcing live HMAC verification and instant invalidation on key revocation or tenant offboarding.
- **Weighted Fair Queueing (WFQ) & Subsystems Bulkheads (`apps/api/aegis/llm/fair_queue.py`, `apps/api/aegis/pipeline/stages.py`)**:
  - Virtual-time `WeightedFairScheduler` enforcing per-tenant `wfq_weight`, work-conserving soft caps, and hard per-tenant `concurrent_llm_limit` ceilings, paired with isolated `BulkheadPool` instances for `llm`, `ingest`, and `db`.
- **Tamper-Evident Audit Chain, Merkle Anchoring & WORM Store (`apps/api/aegis/audit/`, `apps/api/aegis/api/v1/audit.py`, `apps/api/aegis/cli.py`, `apps/worker/tasks.py`)**:
  - Canonical SHA-256 hash chain verification across `app.audit_log`, periodic/on-demand binary SHA-256 Merkle roots persisted in append-only `platform.audit_merkle_anchors` (`REVOKE UPDATE, DELETE`) and written to immutable WORM storage (`LocalWormAnchorStore` or `S3ObjectLockWormStore` with `ObjectLockMode="COMPLIANCE"`).
  - Operator endpoints `POST /v1/audit/verify`, `POST /v1/platform/audit/anchor`, `POST /v1/platform/audit/verify`, scheduled Celery Beat jobs (`aegis.anchor_audit_merkle` every `5m`, `aegis.verify_audit_chains` hourly), and CLI `aegis audit verify` incrementing `aegis_audit_verify_failures_total` and exiting non-zero naming exact tampered `(tenant_id, seq, id)` rows.
- **HTTP Hardening, Idempotency & Chaos Resilience (`apps/api/aegis/core/{security,idempotency,breaker,jwks}.py`, `apps/api/aegis/main.py`)**:
  - `SecurityHardeningMiddleware` enforcing `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, strict `Content-Security-Policy`, `Cache-Control: no-store` on `/v1/*`, body/upload caps, iterative `validate_json_depth`, and request deadlines alongside explicit `CORSMiddleware` allow-lists.
  - `Idempotency-Key` storage in `app.idempotency_records` (`FORCE ROW LEVEL SECURITY`) across mutating `/v1/*` handlers preventing double charges on replay and returning `409 CONFLICT` on body mismatch, plus JWKS circuit breaking (`JwkCache`).

## Done-When Verification Evidence

All Phase 08 "Done when" criteria passed in CI run `48120221907` across static checks, unit suites, Testcontainers integration & chaos suites, `tools.prover.run`, and Docker Compose smoke:

1. **Noisy-Neighbor `10x` Flood Isolation (`< 10%` p99 Shift)**:
   - `tests/integration/test_hardening_and_chaos.py::test_phase_08_noisy_neighbor_10x_flood_p99_under_10pct` (`PASSED`): `10` concurrent Orbit flood workers firing `50` `/v1/chat` requests (`> 12x` Orbit `rpm_limit=4`) produced `>= 45` `429` rejections while Vertex's `10` steady queries completed within `< 10%` of baseline `p99` (`_LatencyMockProvider(latency_seconds=2.5)`, `wfq_weight=300` vs `50`, `concurrent_llm_limit=4` vs `1`).
2. **Audit Tamper Pinpointing & Anchor Verification (`aegis audit verify`)**:
   - `tests/integration/test_hardening_and_chaos.py::test_phase_08_idempotency_limits_security_and_audit_tamper` (`PASSED`): Verified append-only runtime permissions (`ProgrammingError` on `UPDATE app.audit_log` / `DELETE platform.audit_merkle_anchors`), WORM Merkle anchoring, `POST /v1/audit/verify` pinpointing exact tampered `(first_broken_seq, first_broken_id)`, `aegis_audit_verify_failures_total 1.0` metric increment, and `aegis audit verify --tenant orbit` returning exit code `1`.
   - Unit property/chain tests (`tests/unit/test_hardening.py`) verified Merkle tree construction, `LocalWormAnchorStore` write-once collision refusal, `S3ObjectLockWormStore` `COMPLIANCE` lock headers, and full tail-rewrite anchor mismatch detection.
3. **Section 5.6 Chaos Scenarios Tested End-to-End**:
   - `tests/integration/test_hardening_and_chaos.py::test_phase_08_section_5_6_chaos_suite` (`PASSED`):
     - **Redis paused (`docker_redis.pause()`)**: Automatic fallback to local limiter (`aegis_limiter_fallback_active 1.0`) while fail-closed tenant isolation (`404` IDOR) remained intact.
     - **Primary provider fail + slow/cancel + breaker**: Circuit breaker failover to `mock` (`fallback_used=True`) staying open on subsequent calls, plus mid-stream cancellation cleanup (`cancel_router.stream()` + `aclose()` closing upstream generator).
     - **DB replay / outbox idempotency**: Duplicate `request_id` in `record_usage_event` deduplicated cleanly prior to rating.
     - **Poison corrupt PDF ingestion**: Failed safely into dead-letter `IngestJob` (`status="failed"`, non-null `error_code`) without worker retry loops.
4. **Idempotency Zero Double-Charge**:
   - Verified in `test_phase_08_idempotency_limits_security_and_audit_tamper`: Replaying `POST /v1/chat` and `POST /v1/api-keys` with matching `Idempotency-Key` returned cached status/payload with `X-Idempotency-Replayed: true`, `1` `UsageEvent`, and `1` `CostLedger` charge row (`409` on payload mismatch verified on `POST /v1/api-keys` / unit helpers).
5. **CI Verification Summary (`48120221907`)**:
   - **Verify (`147668453558`, `2m4s`)**: `ruff check .` (`All checks passed!`), `ruff format --check .` (`172 files already formatted`), `mypy --strict` (`Success: no issues found in 150 source files`), `pytest -v tests/unit` (`153 passed, 1 warning in 68.82s`), `pii_eval` (`340/340`, `100.00%` precision & recall across `380` sentences), `guardrails_bench` (`+19.082 ms` added p95 across `60` iterations), and `gitleaks` (`43 commits scanned`, `no leaks found`).
   - **Containers & Compose (`147669978225`, `6m21s`)**: `12 passed, 4 warnings in 232.81s (0:03:52)` across all Testcontainers suites (`cost_and_budgets`, `guardrails`, `hardening_and_chaos`, `keycloak_sso`, `observability`, `pii_protection`, `rag_and_chat`, `readyz_containers`), `tools.prover.run` (`12/12` checks across all `19` `app.*` tables on PostgreSQL `16.16`), and Docker Compose `/v1/readyz`, `/v1/healthz`, `404`, and `401` smoke verification.
   - Artifacts: [`ci-verify-highlights.txt`](./ci-verify-highlights.txt), [`ci-hardening-chaos-output.txt`](./ci-hardening-chaos-output.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).

## Scope Notes & Test Boundaries

- Full Testcontainers suites (`PostgresContainer`, `RedisContainer`, `Keycloak`, `Prometheus`, `Alertmanager`) and Docker Compose smoke ran in GitHub Actions `ubuntu-latest` (`48120221907`), while local execution on Windows ran `ruff`, `mypy --strict`, and `pytest tests/unit/test_hardening.py` directly (since local Windows Docker Desktop/WSL2 awaits a system reboot).
- Noisy-neighbor latency isolation in CI ran in-process via `StreamingASGITransport` with a simulated `2.5s` upstream LLM delay (`_LatencyMockProvider`) so single-process Python GIL Presidio overhead stays small relative to LLM I/O latency.
