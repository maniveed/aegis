# Runbook: Tenant Lifecycle (Onboarding to Crypto-Shredding Offboard)

## Scope
End-to-end procedure for provisioning an isolated tenant, validating isolation, and executing irreversible cryptographic offboarding (`crypto-shredding`).

## Security Rules
- `tenant_id` comes solely from verified OIDC claims / API key directory resolution—never from request bodies.
- Offboarding immediately revokes API-key cache entries, invalidates rate-limiter state, marks `platform.tenants.status = "offboarded"`, and destroys wrapped DEK key material in `app.tenant_keys`.

## Onboarding Steps

### 1. Provision Tenant (`platform_admin` Only)
```bash
curl -sf -X POST \
  -H "Authorization: Bearer $AEGIS_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: provision-${TENANT_SLUG}" \
  -d "{\"slug\":\"${TENANT_SLUG}\",\"name\":\"${TENANT_NAME}\",\"plan\":\"enterprise\",\"region\":\"ap-south-1\"}" \
  "https://${AEGIS_HOST}/v1/platform/tenants"
```

### 2. Verify Provisioning & RLS Isolation
- Confirm tenant appears in `GET /v1/platform/tenants` with `status: "active"`.
- Issue an initial user/service API key (`POST /v1/api-keys`), ingest a smoke document (`POST /v1/documents`), and verify isolation via `python -m tools.prover.run`.

## Offboarding Steps (Crypto-Shredding)

### 1. Execute Offboard & DEK Destruction
```bash
curl -sf -X DELETE \
  -H "Authorization: Bearer $AEGIS_ADMIN_TOKEN" \
  "https://${AEGIS_HOST}/v1/platform/tenants/${TENANT_ID}"
```
Expected response (`200 OK`):
```json
{"id":"...","slug":"...","status":"offboarded","shredded_keys":1}
```

### 2. Post-Offboard Verification (Fail-Closed)
1. Call `GET /v1/me` or `GET /v1/documents` with any prior tenant API key or token — confirm `401` or `403` fail-closed rejection (never cached stale `200`).
2. Verify any attempt to unwrap encrypted document chunks/PII raises `DecryptionError` once DEKs are shredded.
3. Run audit chain verification confirming lifecycle actions were hashed cleanly:
   ```bash
   uv run python -m aegis.cli audit verify --tenant "$TENANT_SLUG"
   ```

## Verification Exercise Record
Exercised against live Testcontainers PostgreSQL and Redis in [test_phase_11_runbooks.py](../../tests/integration/test_phase_11_runbooks.py) (`test_runbook_key_rotation_and_tenant_lifecycle`).
