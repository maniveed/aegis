# Phase 02 Isolation Layers (L1-L6 + CI Mutation Guard)

```mermaid
flowchart TB
    Req["HTTP Request (OIDC JWT or API Key)"] --> L1["L1 Auth Boundary (no tenant_id input; Role + Scope check)"]
    L1 --> Dir["Pre-Context Directory (platform.fn_lookup_tenant / fn_lookup_api_key_tenant)"]
    Dir --> L2["L2 Transaction-Local GUC (aegis_app tx: SET LOCAL app.tenant_id = :tid)"]
    L2 --> L3["L3 PostgreSQL FORCE RLS (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)"]
    L3 --> L4["L4 Composite FKs (tenant_id, parent_id) -> (tenant_id, id)"]
    L4 --> L5["L5 Repository AST Guard + Uniform RFC 9457 404 on Foreign/Missing IDs"]
    L5 --> L6["L6 Per-Tenant Wrapped DEK + AES-256-GCM AAD (tenant|table|column|row_id)"]
```

| Layer | Control Implemented | Enforcement Mechanism | Verification |
|---|---|---|---|
| **L1** | Auth & Rule Zero | Principal resolved from verified JWT/HMAC key; zero `tenant_id` in OpenAPI request params/bodies | `test_no_openapi_schema_accepts_tenant_id_input`, `V6_SPOOF_HEADER_BODY_IGNORED` |
| **L2** | Non-privileged DB roles & pool safety | Runtime runs as `aegis_app` (`NOSUPERUSER NOBYPASSRLS`); `set_config('app.tenant_id', ..., true)` commits/resets per tx | `assert_non_privileged_role`, `V1_RAW_SQL_NO_TENANT`, `V2_POOL_POISONING` |
| **L3** | Forced Row-Level Security | `enable_tenant_rls` applies `ENABLE` + `FORCE ROW LEVEL SECURITY` + `tenant_isolation` on all 6 `app.*` tables | `SCHEMA_LINT`, `V3_CROSS_TENANT_DML_SPOOF`, `MUTATION_DROP_RLS` |
| **L4** | Composite tenant foreign keys | `fk_chunks_tenant_document`, `fk_conversations_tenant_user`, `fk_documents_tenant_creator`, `fk_api_keys_tenant_creator` | `V4_COMPOSITE_FK_HIJACK` (tested bypassing RLS) |
| **L5** | ContextVar repository & uniform 404 | `repositories.py` takes zero `tenant_id` args (AST lint); missing vs foreign returns identical 404 | `test_repository_functions_never_accept_tenant_id_parameter`, `V5_API_IDOR_UNIFORM_404` |
| **L6** | Envelope encryption & crypto-shredding | `app.tenant_keys` + `KeyProvider` + AES-256-GCM AAD + `crypto_shred` on tenant offboard | `test_crypto.py`, `V7_CIPHERTEXT_COPY_AAD_FAIL`, `V8_ROTATION_AND_CRYPTO_SHRED` |
