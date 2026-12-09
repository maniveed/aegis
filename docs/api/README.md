# AEGIS HTTP API Reference (`/v1`, OpenAPI `3.1.0`)

- **Machine-Readable Contract**: [`docs/api/openapi.json`](./openapi.json) (`40` paths, `48` operations, `version: 1.0.0`)
- **Interactive Swagger UI (Compose / Local)**: `http://localhost:8000/v1/docs`

## Core Design & Security Rules

1. **No Caller-Supplied `tenant_id` (`AGENTS.md` Rule 4)**: Zero request paths, query parameters, custom headers, or request schemas accept a tenant identifier (`tests/unit/test_rbac_matrix.py::test_no_openapi_schema_accepts_tenant_id_input` enforces this mechanically across the entire OpenAPI schema).
2. **Authentication Schemes**:
   - **OIDC Bearer JWT (`Authorization: Bearer <jwt>`)**: Validated via `RS256` / `ES256` against circuit-broken JWKS (`JwkCache`), enforcing `iss`, `aud`, `exp`, and `nbf`.
   - **Scoped Service API Key (`X-API-Key: ae_live_...` or `Authorization: Bearer ae_live_...`)**: Constant-time HMAC-SHA256 verification intersected with caller role permissions.
   - **Public Health Probes (`@public_route`)**: `/v1/healthz` (liveness) and `/v1/readyz` (PostgreSQL `NOBYPASSRLS` + Redis readiness).
3. **RFC 9457 Error Envelopes**: All error responses use `application/problem+json` (`type`, `title`, `status`, `detail`, `instance`, `code`, `request_id`, optional `reason_codes`), keeping unauthenticated `401`/`403` and cross-tenant IDOR `404` payloads uniform without leaking peer resource existence.
4. **Versioning & Breaking-Change Gate**: Breaking contract changes require `/v2`; additive fields/endpoints ship on `/v1`. Pull requests run `oasdiff/oasdiff-action/breaking` against `origin/main` in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml), and every commit enforces zero OpenAPI schema drift via `python -m tools.export_openapi --check --out docs/api/openapi.json` (`make openapi`) plus Schemathesis fuzzing (`tests/unit/test_openapi_and_contracts.py`).

## Endpoint Groups (`48` Operations)

| Prefix | Operations | Required Roles / Permissions | Purpose |
| --- | ---: | --- | --- |
| `/v1/healthz`, `/v1/readyz` | 2 | `@public_route` | Container liveness & DB/Redis/role health probes |
| `/v1/me` | 1 | Any authenticated role | Active caller identity, resolved tenant UUID/slug, role & effective permissions |
| `/v1/api-keys*` | 3 | `apikey:manage` | Mint, list metadata, and revoke scoped `ae_live_*` service API keys |
| `/v1/documents*` | 5 | `doc:read` / `doc:write` | Upload `.txt`/`.md`/`.pdf`/`.docx`, inspect L4 ingest status, list, fetch, delete |
| `/v1/search` | 1 | `doc:read` | Hybrid pgvector cosine + GIN `tsvector` RRF search inside `TenantContext` |
| `/v1/conversations*` | 4 | `chat:use` | List/create conversations, fetch encrypted message history (`pii:reveal` aware) |
| `/v1/chat` | 1 | `chat:use` | 12-stage RAG chat (sync JSON or SSE streaming with `64`-token L5 holdback window) |
| `/v1/guardrails/*` | 5 | `guardrail:edit` / `audit:read` / `tenant_admin` | Signed YAML policy read/update/reload, masked events, L4 quarantined chunks |
| `/v1/usage*` | 10 | `usage:read` / `usage:admin` / `billing:close` | Usage summary, budget caps, dynamic RPM/TPM rate limits, on-demand rating, monthly PDF statements |
| `/v1/audit*` | 2 | `audit:read` | Inspect per-tenant SHA-256 hash chain and trigger live chain verification |
| `/v1/events` | 1 | `usage:read` | Tenant-scoped live Redis Pub/Sub SSE telemetry (`stage`, `cost`, `alert`) |
| `/v1/platform/tenants*` | 4 | `platform_admin` | Tenant onboarding, zero-downtime DEK version rotation, crypto-shredding offboard |
| `/v1/platform/costs*` | 6 | `cost:read` / `platform_admin` | Content-free cross-tenant cost aggregates (`platform.*`), shared pool allocation, monthly close, provider reconciliation, anomaly alerts, price book |
| `/v1/platform/audit/*` | 3 | `platform_admin` / `security_auditor` | Publish and verify cross-tenant SHA-256 Merkle roots anchored in S3 Object Lock / WORM storage |
