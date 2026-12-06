# AEGIS — Hardened Multi-Tenant AI Gateway

Multi-tenant enterprise AI API gateway implemented phase-by-phase per [AEGIS_Architecture_Blueprint.pdf](./AEGIS_Architecture_Blueprint.pdf) and [AGENTS.md](./AGENTS.md).

## Current Implementation Status

- **Phase 00 — Repo, Runtime & Guardrails (`phase-00-done`)**: FastAPI app factory, `/v1/healthz`, `/v1/readyz`, RFC 9457 `application/problem+json` error model, structured JSON logging with `request_id`, Alembic baseline, Docker Compose stack, `ruff` + `mypy --strict` + `gitleaks` + CI pipeline.
- **Phase 01 — Identity, SSO & RBAC (`phase-01-done`)**: Keycloak 26 realm (`orbit`, `vertex`, `platform`), OIDC RS256/ES256 validation (`JwkCache`), JIT user provisioning, 7-role RBAC matrix (`member`, `analyst`, `tenant_admin`, `security_auditor`, `finance_viewer`, `platform_admin`, `service`), HMAC API keys (`ae_live_...`), fail-closed `@requires` decorator enforcement, `/v1/me`, `/v1/api-keys`, `/v1/platform/tenants`, and bootstrap CLI.
- **Phase 02 — Tenant Isolation Core (`phase-02-done`)**:
  - Least-privilege Postgres roles (`aegis_migrator`, `aegis_app`, `aegis_platform`) with zero `SUPERUSER` or `BYPASSRLS` runtime privileges and startup verification.
  - `FORCE ROW LEVEL SECURITY` + `tenant_isolation` policy (`NULLIF(current_setting('app.tenant_id', true), '')::uuid`) enforced via `enable_tenant_rls` across all `app.*` tables (`users`, `api_keys`, `tenant_keys`, `documents`, `chunks`, `conversations`), composite `(tenant_id, parent_id)` FKs, and migration catalog lint.
  - Transaction-local `TenantContext` (`ContextVar`), AST-enforced tenant-parameter-free `repositories.py`, per-tenant envelope encryption (`KeyProvider`, AES-256-GCM column encryption with row AAD), key rotation, crypto-shredding, uniform `404` on cross-tenant IDOR, colliding `tools/seed/` generator, and `tools/prover/` (8 Attack Matrix vectors, Hypothesis stateful prover, RLS mutation check, and HTML/JSON reporting).

## Key Commands

- `make test`: Run `ruff check`, `ruff format --check`, `mypy --strict`, and unit tests.
- `make test-int`: Run Testcontainers integration suite (Keycloak + Postgres + Redis + Isolation Prover).
- `make prover`: Run `python -m tools.prover.run` against ephemeral PostgreSQL 16 and emit HTML/JSON evidence reports.
- `make up` / `make down`: Boot or tear down the local Docker Compose core stack.
