# Runbook: Canary Tripwire Incident Response

## Scope
Immediate triage, containment, cryptographic audit verification, and remediation when `CanaryTripped` (`increase(aegis_canary_leak_total[5m]) > 0`) or `CrossTenantRlsViolation` fires in Prometheus/Alertmanager.

## Severity & SLA
- **Severity**: P0 Critical Security Incident.
- **Zero-Leak Rule**: Never copy prompt text, chunk plaintext, or canary tokens into tickets, Slack messages, or logs. Inspect only opaque `tenant_id`, `request_id`, `trace_id`, `canary_hash` prefixes, and event timestamps.

## Incident Steps

### 1. Triage Scope Without Exposing Secret Material
1. Capture the firing alert payload (`request_id`, `trace_id`, affected `tenant_id`) from Alertmanager / Grafana Security dashboard (`ops/grafana/dashboards/security.json`).
2. Query audit events filtered by time window and `canary_leak` action (never decrypting customer payloads):
   ```bash
   curl -sf \
     -H "Authorization: Bearer $AEGIS_AUDITOR_TOKEN" \
     "https://${AEGIS_HOST}/v1/audit?limit=50"
   ```
3. Verify hash chain and WORM Merkle root have not been tampered with:
   ```bash
   uv run python -m aegis.cli audit verify
   ```

### 2. Prove Database & Vector Isolation Integrity
Run the formal Tenant Isolation Prover to determine whether a database/vector bug occurred or an application-layer leak path was triggered:
```bash
uv run python -m tools.prover.run \
  --html-out /tmp/incident-prover.html \
  --json-out /tmp/incident-prover.json
```
Inspect any failing invariant in `/tmp/incident-prover.json`.

### 3. Containment & Revocation
1. Immediately revoke API keys / offboard compromised test or source tenant if external exfiltration is confirmed (`DELETE /v1/platform/tenants/${TENANT_ID}` per [tenant-lifecycle.md](tenant-lifecycle.md)).
2. Rotate tenant DEKs immediately (`POST /v1/platform/tenants/${TENANT_ID}/keys/rotate` per [key-rotation.md](key-rotation.md)).
3. Rotate Cognito app client secrets / KMS signing keys via Secrets Manager if credential exposure is suspected, and force ECS service redeployment (`rollback.md`).

### 4. Root-Cause Remediation & Closure
- Add a regression test replicating the exact leak vector to `tests/security/` or `tools/gauntlet/`.
- Confirm `CanaryTripped` clears, `/v1/readyz` passes, `tools.prover.run` exits `0`, and `aegis.cli audit verify` confirms intact Merkle anchor.

## Verification Exercise Record
Exercised against live Testcontainers PostgreSQL, Redis, and output guardrails in [test_phase_11_runbooks.py](../../tests/integration/test_phase_11_runbooks.py) (`test_runbook_canary_incident_response`).
