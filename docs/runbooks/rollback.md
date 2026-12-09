# Runbook: Emergency Rollback

## Scope
Restoring service immediately after a bad deployment (`5xx` burn, `readyz` failures, failed migration, or latency regression).

## Immediate Containment (< 5 Minutes)

### 1. Revert ECS Service to Previous Task Definition Digest
Because `release.yml` and Terraform pin immutable container digests, roll back compute without rebuilding:
```bash
aws ecs update-service \
  --cluster aegis-demo-cluster \
  --service aegis-demo-api \
  --task-definition "<PREV_TASK_DEFINITION_ARN>" \
  --force-new-deployment
aws ecs wait services-stable \
  --cluster aegis-demo-cluster \
  --service aegis-demo-api
```
ECS `deployment_circuit_breaker` (`rollback = true`) also halts unhealthy deployments automatically when tasks fail `/v1/healthz`.

### 2. Local Compose Rollback
Point `AEGIS_IMAGE` to the previously verified GHCR `@sha256:` digest and restart without shell commands:
```bash
docker compose -f ops/compose/compose.yaml up -d --no-build api worker
```

### 3. Database Migration Decision Matrix
- **Preferred (Additive Schema)**: Keep the backward-compatible schema migration applied and revert only application code (`PREV_TASK_DEFINITION_ARN`).
- **Only when no data-loss drop ran**: Run a targeted Alembic downgrade by one step before rolling back app containers:
  ```bash
  uv run alembic -c apps/api/alembic.ini downgrade -1
  uv run python -m tools.check_migrations
  ```
- **Never** run `NO FORCE ROW LEVEL SECURITY` or grant `BYPASSRLS` during incident response.

## Post-Rollback Verification
1. Verify health endpoints and read-only stability:
   ```bash
   curl -sf http://localhost:8000/v1/healthz
   curl -sf http://localhost:8000/v1/readyz
   ```
2. Verify cross-tenant RLS isolation and audit integrity remain intact:
   ```bash
   uv run python -m tools.prover.run
   uv run python -m aegis.cli audit verify
   ```

## Verification Exercise Record
Exercised in [test_phase_11_runbooks.py](../../tests/integration/test_phase_11_runbooks.py) (`test_runbook_deploy_and_rollback_checks`).
