# ADR-0003: PostgreSQL RLS Roles, Pre-Context Auth Directory, and Envelope Encryption

- **Status**: Accepted
- **Date**: 2026-12-06
- **Phase**: Phase 02 — Tenant isolation core

## Context

Phase 02 implements defense-in-depth layers L1–L6 across database roles, PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`), composite foreign keys, transaction-scoped `TenantContext`, per-tenant AES-256-GCM envelope encryption, and `tools/prover`. Two structural requirements must reconcile cleanly without introducing a `BYPASSRLS` runtime role:

1. The runtime API connects as `aegis_app` (`NOSUPERUSER`, `NOBYPASSRLS`), yet Stage 2/3 must resolve an incoming JWT `tid` claim or API key prefix before `app.tenant_id` is set on the transaction.
2. Per-tenant envelope encryption must support crypto-shredding on tenant offboarding without incurring per-tenant AWS KMS CMK overhead unless desired.

## Decisions

1. **Three PostgreSQL Roles Without Any `BYPASSRLS` Role**:
   - `aegis_migrator`: owns all `app.*` and `platform.*` objects and executes DDL via Alembic.
   - `aegis_app`: `LOGIN NOSUPERUSER NOBYPASSRLS`, DML only (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) on `app.*` tables; zero direct read/write access on `platform.*` tables.
   - `aegis_platform`: `LOGIN NOSUPERUSER NOBYPASSRLS`, reads `platform.*` tables/views (used by platform-scoped operations in Phase 06+).
   - No runtime connection or `SECURITY DEFINER` owner uses `SUPERUSER` or `BYPASSRLS`.

2. **Pre-Context Auth Resolution via Non-Secret Directory + `FORCE RLS`**:
   - JWT authentication resolves `tid` (`slug` or UUID) to `tenant_id` through a narrow `SECURITY DEFINER` function `platform.fn_lookup_tenant(p_tid text)` reading `platform.tenants`, then sets `SELECT set_config('app.tenant_id', :tid, true)` before querying/upserting `app.users` directly as `aegis_app` under `FORCE RLS`.
   - API-key authentication maps `ae_live_<8hex>` to `tenant_id` via `platform.api_key_directory(prefix, tenant_id)` (containing zero hashes or scopes) through `platform.fn_lookup_api_key_tenant(p_prefix text)`, sets `app.tenant_id`, and then verifies `secret_hash`, `revoked_at`, `expires_at`, and creator status directly on `app.api_keys` under `FORCE RLS`.

3. **Forced Row-Level Security & Composite Foreign Keys**:
   - Every table in schema `app` with `tenant_id` receives `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and the `tenant_isolation` policy using `NULLIF(current_setting('app.tenant_id', true), '')::uuid`.
   - Child tables (`app.chunks`, `app.conversations`) enforce composite foreign keys `(tenant_id, parent_id)` referencing `(tenant_id, id)` on their parent tables.
   - A migration-lint test queries `pg_class` and `pg_policies` and fails CI if any `app.*` tenant table lacks RLS, `FORCE RLS`, or the policy.

4. **Envelope Encryption (`KeyProvider`) & Crypto-Shredding**:
   - Each tenant has versioned 256-bit DEKs stored wrapped in `app.tenant_keys`.
   - `KeyProvider` defines `wrap_dek(tenant_id, raw_dek)` and `unwrap_dek(tenant_id, wrapped_dek, kms_ref)` behind two implementations: `LocalKeyProvider` (HKDF/AES-GCM KEK bound to `tenant_id` AAD for dev/CI) and `AwsKmsKeyProvider` (passing `EncryptionContext={"tenant_id": str(tenant_id)}`).
   - Sensitive columns (`documents.content_enc`, `chunks.text_enc`) encrypt plaintext using AES-256-GCM with `AAD = f"{tenant_id}|{table}|{column}|{row_id}"` (`12-byte` nonce prefix + tag).
   - Offboarding a tenant (`crypto_shred`) marks `platform.tenants.status = 'offboarded'` and destroys the tenant's wrapped DEKs in `app.tenant_keys`, rendering all encrypted payloads permanently unrecoverable.

5. **Repository & Endpoint Invariants**:
   - All tenant repository methods read `tenant_id` exclusively from `TenantContext` (`ContextVar`), never from method arguments.
   - All tenant-scoped `GET`/`DELETE` endpoints return an identical RFC 9457 `404 Not Found` body and headers whether an ID does not exist or belongs to another tenant.

## Consequences

- Zero `BYPASSRLS` roles exist in the database cluster, and runtime startup verifies `NOT rolsuper AND NOT rolbypassrls` on `current_user`.
- Pooled `asyncpg` connections cannot leak tenant identity across requests because `set_config(..., true)` is transaction-local.
- Phase 02's `tools/prover` tests each layer (`L1`–`L6`) independently and proves CI fails if any RLS policy is removed.
