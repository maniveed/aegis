# Phase 02 Evidence — Tenant Isolation Core

## Verified on Local & GitHub Actions (`ubuntu-latest`)

All Phase 02 requirements and "Done when" checks were verified end-to-end against real PostgreSQL 16 (`pgvector/pgvector:pg16`) and Docker Compose in GitHub Actions run [`47672319502`](https://github.com/maniveed/aegis/actions/runs/47672319502):

1. **PostgreSQL Roles (`NOSUPERUSER NOBYPASSRLS`) & Forced Row-Level Security (`0003_tenant_isolation_core`)**:
   - Created `aegis_migrator` (object owner), `aegis_app` (`LOGIN NOSUPERUSER NOBYPASSRLS`, DML on `app.*` only, zero privileges on `platform.*` tables), and `aegis_platform` (`LOGIN NOSUPERUSER NOBYPASSRLS`, `platform.*` tables).
   - Pre-context authentication lookup resolves tenant slug/UUID or API key prefix via `SECURITY DEFINER` directory functions (`platform.fn_lookup_tenant`, `platform.fn_lookup_api_key_tenant`) owned by `aegis_migrator`, then sets transaction-local `app.tenant_id` before querying/upserting `app.users` or `app.api_keys` under `FORCE RLS`.
   - API startup (`apps/api/aegis/main.py`) and `/v1/readyz` assert `rolsuper = false AND rolbypassrls = false` for runtime connections.
   - `SCHEMA_LINT` queries `pg_class`, `pg_policies`, `pg_roles`, and `information_schema.table_privileges` and confirms all 6 `app.*` tables (`users`, `api_keys`, `tenant_keys`, `documents`, `chunks`, `conversations`) enforce `FORCE ROW LEVEL SECURITY` with `tenant_isolation`.

2. **Isolation Prover Suite, Hypothesis Stateful Machine & Mutation Check (`tools/prover/`)**:
   - Colliding seed fixture (`tools/seed/seed_tenants.py`) creates Orbit Health and Vertex Bank records sharing identical `email` (`alice@shared.example`), `idp_subject` (`shared-analyst-sub`), document title (`Q3 Strategic Risk Memo`), and conversation title (`Board Q3 Briefing`).
   - All 8 Attack Matrix vectors (`V1_RAW_SQL_NO_TENANT` through `V8_ROTATION_AND_CRYPTO_SHRED`) plus `HYPOTHESIS_STATEFUL` (`15` randomized traces x `8` steps against an independent oracle) passed 100%.
   - **Mutation Proof (`MUTATION_DROP_RLS`)**: Temporarily disabling RLS on `app.documents` causes both `assert_rls_schema_lint` and `assert_no_tenant_returns_zero` to detect the vulnerability and fail (`caught_by_lint=True, caught_by_query=True`); restoring `FORCE RLS` re-establishes 100% pass.
   - Prover HTML report: [prover-report.html](./prover-report.html)
   - Prover JSON report: [prover-report.json](./prover-report.json)
   - CI & Prover terminal transcript: [ci-prover-output.txt](./ci-prover-output.txt)
   - Defense-in-depth architecture diagram: [isolation-layers.md](./isolation-layers.md)

3. **Envelope Encryption, Ciphertext Transplant & Crypto-Shredding**:
   - Column values (`app.documents.content_enc`, `app.chunks.text_enc`) use AES-256-GCM with AAD `f"{tenant_id}|{table}|{column}|{row_id}"` under per-tenant versioned DEKs wrapped by `KeyProvider` (`LocalKeyProvider` in dev/CI, `AwsKmsKeyProvider` with `EncryptionContext={"tenant_id": ...}` for AWS KMS).
   - Transplanting Orbit ciphertext into Vertex fails GCM tag authentication (`DecryptionError` -> HTTP `410` without leaking plaintext).
   - Key rotation (`POST /v1/platform/tenants/{id}/keys/rotate`) increments `key_version` while keeping prior versions decryptable until offboarding; offboarding (`DELETE /v1/platform/tenants/{id}`) crypto-shreds wrapped DEKs in `app.tenant_keys`, rendering Orbit data permanently unreadable while Vertex remains unaffected.

4. **Static Guardrails & Constraints**:
   - `tests/unit/test_repositories_ast.py` enforces via AST that zero functions or methods in `apps/api/aegis/db/repositories.py` accept `tenant_id`, `tid`, `org_id`, or `organization_id` parameters.
   - `tests/unit/test_rbac_matrix.py` enforces every `/v1` route declares an explicit auth policy and zero OpenAPI parameters or request schemas expose `tenant_id`.
   - Local unit checks pass (`111 passed`), `ruff` + `mypy --strict` + `gitleaks` are clean.

5. **Notes / Scope Boundaries**:
   - Because local Windows WSL2 installation is pending a host reboot, live container execution (Postgres 16, Keycloak 26, Redis, Testcontainers, `tools/prover`, and Docker Compose) ran on GitHub Actions `ubuntu-latest`.
   - `AwsKmsKeyProvider` was verified in unit tests against a mock KMS client enforcing `EncryptionContext={"tenant_id": ...}` rather than a live AWS KMS account.
   - Decision record: [0003-rls-roles-and-crypto-design.md](../../adr/0003-rls-roles-and-crypto-design.md).
