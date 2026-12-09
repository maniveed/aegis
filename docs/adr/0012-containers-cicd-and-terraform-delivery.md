# ADR-0012: Hardened Container Delivery, Multi-Gate CI/CD, and Zero-NAT AWS Terraform

- **Status**: Accepted
- **Date**: 2026-12-09
- **Deciders**: Platform Engineering & Security

## Context

Phase 11 delivers reproducible container builds, automated static/contract/supply-chain CI gates, AWS Terraform infrastructure in `ap-south-1`, a one-command full observability demo (`make demo`), and verified operational runbooks. Supply-chain compromises, OpenAPI contract regressions, unreviewed IAM or network over-exposure, and accidental NAT Gateway spend are primary risks.

## Decisions

1. **Shell-less Digest-Pinned Production Image (`ops/compose/Dockerfile`)**:
   - Base runtime and builder stages pin `python:3.12-slim` by immutable SHA-256 manifest digest (`@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`).
   - Final runtime layer strips `/bin/sh`, `/bin/dash`, `/bin/bash`, `curl`, and `wget`, runs as non-root UID/GID `10001`, binds read-only `/tmp` in Fargate, and boots directly via exec-form `["python", "-m", "aegis.entrypoint"]`.
2. **Defense-in-Depth GitHub Actions Pipelines**:
   - `ci.yml`: Enforces Ruff, `mypy --strict`, AST Alembic `FORCE ROW LEVEL SECURITY` / no-`BYPASSRLS` checks (`tools.check_migrations`), deterministic OpenAPI 3.1 drift checks (`tools.export_openapi --check`), PR breaking-change detection (`oasdiff`), pytest coverage gates (`unit` + `integration`), Testcontainers isolation + Prover proof, Core smoke + `k6`, and full `make demo` verification.
   - `security.yml`: Runs on PRs, `main`, and nightly schedules executing license compliance (`tools.check_licenses`), Bandit SAST, `pip-audit --strict` against locked non-URL PyPI packages, `gitleaks`, `hadolint`, Trivy FS & image scans (`CRITICAL,HIGH`), runtime shell-absence assertions, and Syft SPDX SBOM upload.
   - `terraform.yml`: Enforces `terraform fmt`, `validate`, `tflint` (`tflint-ruleset-aws`), `Checkov`, PR plan commenting, and a manual `demo-apply` environment gate on `main`.
   - `release.yml`: On `v*` tags, gates build with Trivy prior to GHCR push, emits Syft SPDX SBOM, performs keyless OIDC `cosign sign` + `cosign attest`, generates SLSA build provenance (`actions/attest-build-provenance`), verifies the signature via `cosign verify`, boots and curls the pulled immutable digest, and optionally rolls out ECS with auto-rollback on failed smoke probes.
3. **Zero-NAT Two-AZ AWS Terraform Architecture (`ops/terraform/`)**:
   - Private app (`ECS Fargate`) and isolated data (`RDS PostgreSQL 16`, `ElastiCache Redis`) subnets in `ap-south-1a` and `ap-south-1b` communicate exclusively over S3 Gateway + PrivateLink Interface VPC Endpoints (`ecr`, `logs`, `kms`, `secretsmanager`, `sts`, `ssm`), eliminating hourly NAT Gateway fees.
   - Customer-managed KMS keys with annual rotation encrypt RDS, Redis, S3 Object Lock WORM audit archives, SNS alerts, and CloudWatch log groups (`365` days retention). RDS uses AWS Secrets Manager managed master credentials plus IAM DB auth (`aegis_app`, `aegis_platform`), never runtime `BYPASSRLS`.
   - Day-one `aws_budgets_budget` and CloudWatch alarms notify SNS on forecasted 80% / actual 100% monthly spend, ALB 5xx, ECS CPU, and RDS storage pressure.

## Consequences

- Upstream base image digest bumps require intentional PR review of `ops/compose/Dockerfile` and passing `security.yml` Trivy checks.
- Container health checks and ECS overrides must use JSON exec arrays invoking Python directly (no shell interpolation).
- New routes must stay synchronized with `docs/api/openapi.json` (`make openapi`), and every new `app.*` table migration must apply `enable_tenant_rls(...)`.
