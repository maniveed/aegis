# Runbook: Release & Deployment

## Scope
Deploying an immutable, signed AEGIS API/worker release (`vX.Y.Z`) cleanly to GHCR / AWS ECS Fargate or bringing up the full local observability stack (`make demo`).

## Preconditions
- `CI`, `Security`, `Gauntlet`, and (when IaC changed) `Terraform` workflows are green on `main`.
- No pending unexported API contract changes:
  ```bash
  uv run python -m tools.export_openapi --check --out docs/api/openapi.json
  uv run python -m tools.check_migrations
  ```
- Tag releases are strictly additive; backward-incompatible OpenAPI removals fail `oasdiff` in `ci.yml`.

## Steps

### 1. Cut Release Tag & Verify Supply Chain
1. Tag the tested commit on `main`:
   ```bash
   git tag -a v0.11.0 -m "Release v0.11.0"
   git push origin v0.11.0
   ```
2. Wait for `.github/workflows/release.yml` to finish:
   - Confirms Trivy `CRITICAL,HIGH` image scan passes before GHCR push.
   - Signs `ghcr.io/<owner>/aegis/aegis-api@sha256:<digest>` keyless via Sigstore OIDC.
   - Attaches Syft SPDX SBOM and SLSA provenance.
3. Independently verify the published image digest:
   ```bash
   cosign verify \
     --certificate-identity-regexp="^https://github\.com/maniveed/aegis/\.github/workflows/release\.yml@.*$" \
     --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
     "ghcr.io/maniveed/aegis/aegis-api@sha256:<digest>"
   ```

### 2. Schema Migration (Additive First)
Run database migrations using the non-runtime migration command (`aegis_migrator` owner, never runtime `aegis_app`):
```bash
uv run alembic -c apps/api/alembic.ini upgrade head
uv run python -m tools.check_migrations
```

### 3. ECS Fargate Rollout (When `AWS_DEPLOY_ROLE_ARN` Is Set)
`release.yml` snapshots the active task definition ARN (`PREV_TD`), registers a new revision referencing the immutable `@sha256:` digest, updates the ECS service (`deployment_circuit_breaker` enabled), waits for `services-stable`, and probes `/v1/healthz` + `/v1/readyz`.

### 4. Local Full-Stack Demo Verification
```bash
make demo
curl -sf http://localhost:8000/v1/readyz
curl -sf http://localhost:3000/api/health
```

## Post-Deploy Verification
- Confirm `GET /v1/healthz` returns `{"status":"ok"}` and `GET /v1/readyz` returns `{"status":"ready","checks":{"postgres":"ok","redis":"ok"}}`.
- Run `uv run python -m aegis.cli audit verify` (zero tamper errors) and confirm zero new `SloFastBurn` or `5xx` spikes.

## Verification Exercise Record
Exercised automatically in [test_phase_11_runbooks.py](../../tests/integration/test_phase_11_runbooks.py) (`test_runbook_deploy_and_rollback_checks`) and CI release workflow (`v0.11.0`).
