# Runbook: Envelope Key Rotation (DEK & KEK)

## Scope
Zero-downtime rotation of a tenant's Data Encryption Key (DEK) version while preserving decryption access to existing encrypted chunks, messages, and PII vault rows.

## Security Rules
- Only `platform_admin` identities holding `key:rotate` may call key rotation endpoints.
- **Never** log plaintext DEKs, KEKs, wrapped ciphertexts, or bearer tokens.
- Prior DEK rows stay in `app.tenant_keys` with `status = "retired"` (not deleted) so historical rows decrypt transparently until optionally re-wrapped.

## Steps

### 1. Trigger Zero-Downtime DEK Rotation
Use an `Idempotency-Key` so retries never mint duplicate key versions:
```bash
curl -sf -X POST \
  -H "Authorization: Bearer $AEGIS_ADMIN_TOKEN" \
  -H "Idempotency-Key: rotate-${TENANT_ID}-$(date +%s)" \
  "https://${AEGIS_HOST}/v1/platform/tenants/${TENANT_ID}/keys/rotate"
```
Expected `200 OK` response fields:
- `key_version`: incremented integer (`N + 1`)
- `status`: `"active"`
- `kms_key_ref`: active KMS master reference (`local-dev-kek-v1` or AWS KMS CMK ARN)

### 2. Verify Backward Compatibility & Forward Encryption
1. Confirm newly ingested documents/PII encrypt using the new `key_version`.
2. Confirm queries/searches over documents created *prior* to rotation still decrypt cleanly using retired `key_version <= N` rows in `app.tenant_keys`.
3. Confirm audit log verification passes cleanly:
   ```bash
   uv run python -m aegis.cli audit verify --tenant "$TENANT_SLUG"
   ```

### 3. Annual Root KMS Master Key (KEK) Rotation
AWS KMS customer-managed keys (`modules/data` and `modules/network`) have `enable_key_rotation = true`. AWS automatically rotates backing key material annually while preserving prior key material to unwrap older DEK ciphertexts transparently.

## Verification Exercise Record
Exercised against live Testcontainers PostgreSQL in [test_phase_11_runbooks.py](../../tests/integration/test_phase_11_runbooks.py) (`test_runbook_key_rotation_and_tenant_lifecycle`).
