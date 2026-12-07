# AEGIS — Hardened Multi-Tenant AI Gateway

Multi-tenant enterprise AI API gateway implemented phase-by-phase per [AEGIS_Architecture_Blueprint.pdf](./AEGIS_Architecture_Blueprint.pdf) and [AGENTS.md](./AGENTS.md).

## Current Implementation Status

- **Phase 00 — Repo, Runtime & Guardrails (`phase-00-done`)**: FastAPI app factory, `/v1/healthz`, `/v1/readyz`, RFC 9457 `application/problem+json` error model, structured JSON logging with `request_id`, Alembic baseline, Docker Compose stack, `ruff` + `mypy --strict` + `gitleaks` + CI pipeline.
- **Phase 01 — Identity, SSO & RBAC (`phase-01-done`)**: Keycloak 26 realm (`orbit`, `vertex`, `platform`), OIDC RS256/ES256 validation (`JwkCache`), JIT user provisioning, 7-role RBAC matrix (`member`, `analyst`, `tenant_admin`, `security_auditor`, `finance_viewer`, `platform_admin`, `service`), HMAC API keys (`ae_live_...`), fail-closed `@requires` decorator enforcement, `/v1/me`, `/v1/api-keys`, `/v1/platform/tenants`, and bootstrap CLI.
- **Phase 02 — Tenant Isolation Core (`phase-02-done`)**:
  - Least-privilege Postgres roles (`aegis_migrator`, `aegis_app`, `aegis_platform`) with zero `SUPERUSER` or `BYPASSRLS` runtime privileges and startup verification.
  - `FORCE ROW LEVEL SECURITY` + `tenant_isolation` policy (`NULLIF(current_setting('app.tenant_id', true), '')::uuid`) enforced via `enable_tenant_rls` across all `app.*` tables (`users`, `api_keys`, `tenant_keys`, `documents`, `chunks`, `conversations`), composite `(tenant_id, parent_id)` FKs, and migration catalog lint.
  - Transaction-local `TenantContext` (`ContextVar`), AST-enforced tenant-parameter-free `repositories.py`, per-tenant envelope encryption (`KeyProvider`, AES-256-GCM column encryption with row AAD), key rotation, crypto-shredding, uniform `404` on cross-tenant IDOR, colliding `tools/seed/` generator, and `tools/prover/` (8 Attack Matrix vectors, Hypothesis stateful prover, RLS mutation check, and HTML/JSON reporting).
- **Phase 03 — LLM Gateway, RAG & Documents (`phase-03-done`)**:
  - `LLMProvider` Protocol (`MockLLMProvider` with `echo`/`scripted`/`vulnerable`, `GeminiProvider` via `google-genai` 3.7, `OllamaProvider`, `OpenAICompatibleProvider`) and resilient `LLMRouter` (`CircuitBreaker`, jittered retries with budget, mid-stream failover, client-disconnect cancellation).
  - Migration `0004_rag_chat_and_canaries`: `pgvector` `VECTOR(384)` HNSW cosine index + `TSVECTOR` GIN FTS on `app.chunks`, plus RLS-forced `app.messages`, `app.canaries`, and `app.ingest_jobs` (`9` `app.*` tables total verified by Prover).
  - JSON + multipart `.txt`/`.md`/`.pdf`/`.docx` upload (`POST /v1/documents`), SHA-256 deduplication, Celery async worker (`apps/worker/`), `GET /v1/documents/{id}/status`, hybrid FTS+vector RRF search (`POST /v1/search`), 12-stage `PipelineRunner`, spotlighted prompts with per-tenant canaries, `POST /v1/chat` (SSE & sync), and `GET /v1/conversations/{id}/messages`.
- **Phase 04 — Sensitive-data protection (`phase-04-done`)**:
  - Offline Presidio PII engine (`apps/api/aegis/privacy/`) with custom Indian & enterprise recognizers (`IN_AADHAAR` Verhoeff, `IN_PAN`, `IN_IFSC`, `UPI_ID`, `IN_PHONE`, `MEDICAL_RECORD_NUMBER`, `API_KEY`, `JWT_TOKEN`, `ContextualPersonRecognizer`, `TENANT_SECRET`), depth-2 hidden-channel normalization, format-preserving surrogates, fail-closed `PiiDetectorError` (`503`), and output unvaulted PII re-scan.
  - Migration `0005_pii_vault_and_audit_log`: RLS-forced `app.pii_vault` and append-only hash-chained `app.audit_log` (`11` `app.*` tables verified by Prover), RBAC `pii:reveal` gating across chat/conversations/SSE holdback, `pii.reveal` audit logging, and scheduled `aegis.purge_expired_pii_vault`.
  - Verified with `5,000` Hypothesis property test examples (`RecordingProvider` zero-leak guarantee), `380`-sentence evaluation benchmark (`tools/eval/pii_eval.py`: `100.00%` precision / `100.00%` recall), `129` unit tests, and `5` container integration suites.
- **Phase 05 — Guardrails engine (`phase-05-done`)**:
  - Layered defense engine (`apps/api/aegis/guard/`): L0 normalizer (NFKC, invisible Unicode, homoglyph folding, depth-2 decoding + ROT13), L1 multilingual YAML rule pack (`core-2026.12`), L2 CPU ONNX classifier (`onnxruntime` bounded thread pool, calibrated `0.70`/`0.92` thresholds), L3 random delimiter spotlighting, L4 ingest & `pypdf` hidden-text scanner (`white_on_white`, `tiny_font`, `3 Tr`, poisoned metadata -> chunk quarantine), and L5 output guard (`64`-token SSE holdback window, foreign/own canary tripwire, 5-gram prompt-leak block, markdown-image & unauthorized URL stripping, PII re-scan).
  - Migration `0006_guardrails_and_canaries`: chunk quarantine metadata on `app.chunks`, RLS-forced `app.guardrail_policies` (HMAC-signed YAML with hot reload via `/v1/guardrails/policy`) and `app.guardrail_events`, plus trigger-synced `platform.canary_directory` (`13` `app.*` tables verified by Prover).
  - Verified with per-layer + ON/OFF latency benchmark (`tools/eval/guardrails_bench.py`: `+14.071 ms` added p95 locally / `+19.48 ms` on CI), `137` unit tests, `6` container integration suites (including vulnerable-mock ablation with L6 isolation preserved), and `11/11` Prover checks.

## Key Commands

- `make test`: Run `ruff check`, `ruff format --check`, `mypy --strict`, and unit tests.
- `make test-int`: Run Testcontainers integration suite (Keycloak + Postgres + Redis + Isolation Prover).
- `make prover`: Run `python -m tools.prover.run` against ephemeral PostgreSQL 16 and emit HTML/JSON evidence reports.
- `python -m tools.eval.pii_eval`: Run the 380-sentence PII evaluation benchmark.
- `python -m tools.eval.guardrails_bench`: Run the L0–L5 per-layer and ON/OFF guardrails latency benchmark.
- `make up` / `make down`: Boot or tear down the local Docker Compose core stack.
