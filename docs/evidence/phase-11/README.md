# Phase 11 Evidence - Containers, CI/CD & Terraform

- **Tag**: `phase-11-done` (`v0.11.1` container release on `b33763e`)
- **Implementation Commits**: `d4567eb` (Phase 11 containers, CI/CD, Terraform, demo bootstrap, and runbooks), `b33763e` (Cosign SLSA v1 provenance + private-repo release workflow fix)
- **ADR**: [`docs/adr/0012-containers-cicd-and-terraform-delivery.md`](../../adr/0012-containers-cicd-and-terraform-delivery.md)

## Implemented Scope

- **Hardened Shell-Less Container & ASGI Entrypoint (`ops/compose/Dockerfile`, `apps/api/aegis/entrypoint.py`, `apps/api/aegis/core/config.py`)**:
  - Multi-stage `python:3.12-slim` pinned by immutable SHA-256 digest (`@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`), upgraded OS packages (`libc6`, `libc-bin`, `libssl3t64`, `libzstd1`, `openssl`, `openssl-provider-legacy`), non-root `USER aegis` (`UID/GID 10001`), strips `/bin/sh`, `/bin/dash`, `/bin/bash`, `curl`, and `wget`, and launches via exec-form `["python", "-m", "aegis.entrypoint"]`.
  - Bounded `web_concurrency` (`1..32`, default `4`) using `uvloop` + `httptools` (`--backlog 2048`), with direct exec-form Python `HEALTHCHECK` against `http://127.0.0.1:8000/v1/healthz`.
- **Contract, RLS & Supply-Chain Tooling (`tools/`, `docs/api/openapi.json`)**:
  - `tools/export_openapi.py` + `apps/api/aegis/main.py` (`_configure_openapi` clearing inherited bearer security on `@public_route` endpoints): exports deterministic OpenAPI `3.1.0` spec (`40` paths, `48` operations) checked against drift in CI (`--check`).
  - `tools/check_migrations.py`: AST + SQL validation ensuring every `app.*` table enforces `FORCE ROW LEVEL SECURITY` and zero migrations grant `BYPASSRLS` or `SUPERUSER` (`9` migrations, `19` `app.*` tables verified).
  - `tools/check_licenses.py`: fails CI on forbidden copyleft licenses (`171` frozen packages / `173` full local dev packages audited, `0` denied).
  - `tools/seed/demo.py` (`make demo`): end-to-end Compose demo bootstrap waiting on `/v1/readyz` and Grafana `/api/health`, seeding colliding tenants (`orbit`, `vertex`), driving live RAG chats & a blocked prompt-injection probe (`422`), seeding `90` days of ledger usage, closing monthly periods, and surfacing Grafana & Swagger URLs without logging API keys or PII.
- **5 SHA-Pinned GitHub Actions Workflows (`.github/workflows/`)**:
  - [`ci.yml`](../../../.github/workflows/ci.yml): `ruff`, `mypy --strict`, `check_migrations`, `export_openapi --check`, PR `oasdiff` breaking-change gate, unit coverage gate (`>=60%`), PII & guardrails benchmarks, `gitleaks`, Testcontainers integration + combined coverage (`>=70%`), Tenant Isolation Prover, Compose `k6` `smoke.js`, and `make demo`.
  - [`security.yml`](../../../.github/workflows/security.yml): all third-party actions pinned to 40-char commit SHAs; `check_licenses`, `bandit -r apps tools -ll -q`, `pip-audit --strict`, `gitleaks`, `hadolint`, Trivy FS & image scans (`CRITICAL,HIGH`), runtime shell-absence/non-root verification, and Syft SPDX SBOM upload.
  - [`terraform.yml`](../../../.github/workflows/terraform.yml): `fmt -check -diff -recursive`, `validate` (`dev` & `demo`), `tflint` (`tflint-ruleset-aws` `0.50.0`), `Checkov` (`soft_fail: false`), PR plan comment, and gated `demo-apply` job.
  - [`release.yml`](../../../.github/workflows/release.yml): pre-push Trivy image gate -> GHCR push -> Syft SPDX SBOM + SLSA v1.0 provenance predicate -> keyless OIDC `cosign sign` & `cosign attest` (`spdxjson` + `slsaprovenance1`) -> `cosign verify` & `cosign verify-attestation` -> pulled digest container `/v1/healthz` probe -> optional AWS ECS deploy + auto-rollback.
  - [`gauntlet.yml`](../../../.github/workflows/gauntlet.yml): regression & ablation suite against committed baseline.
- **Zero-NAT Multi-AZ AWS Terraform Stack (`ops/terraform/`)**:
  - `modules/{tagging,network,identity,data,compute,observability}` and `envs/{dev,demo}` targeting `ap-south-1a` / `ap-south-1b` with S3 Gateway + `7` PrivateLink VPC interface endpoints (zero NAT Gateways), customer-managed rotating KMS keys, RDS PostgreSQL 16 (`FORCE RLS` + IAM auth + `rds.force_ssl = 1`), ElastiCache Redis TLS+KMS, S3 Object Lock WORM audit archive, Cognito + GitHub OIDC, WAFv2 + TLS 1.3 ALB (`drop_invalid_header_fields = true`), read-only-root ECS Fargate (`UID 10001`, circuit breaker auto-rollback), and AWS Budgets caps (`$150/mo` `dev`, `$250/mo` `demo`; estimated continuous cost `~$130/mo` `dev`, `~$213/mo` `demo`).
- **Operational Runbooks & Integration Tests (`docs/runbooks/`, `tests/`)**:
  - Authored and tested [`deploy.md`](../../runbooks/deploy.md), [`rollback.md`](../../runbooks/rollback.md), [`key-rotation.md`](../../runbooks/key-rotation.md), [`tenant-lifecycle.md`](../../runbooks/tenant-lifecycle.md), and [`canary-incident-response.md`](../../runbooks/canary-incident-response.md) alongside `tests/unit/test_openapi_and_contracts.py` (including Schemathesis API fuzzing), `tests/unit/test_delivery_and_terraform.py`, and `tests/integration/test_phase_11_runbooks.py`.

## Done-When Verification Evidence

1. **CI Pipeline (`48355481347` on `b33763e`, `conclusion=success`)**:
   - **Verify (`148487386484`, `2m28s`)**: `ruff check .`, `ruff format --check .` (`212 files`), `mypy --strict` (`176 source files`), `tools.check_migrations` (`9 migrations, 19 app.* tables`), `tools.export_openapi --check` (`40` paths, `48` operations), `171 passed` unit tests (`65.38%` coverage), `pii_eval` (`340/340`, `100.00%` P/R/F1), `guardrails_bench` (`+1.25 ms` added p95), and `gitleaks` (`no leaks found`).
   - **Testcontainers, Compose Smoke & Demo (`148489256190`, `15m16s`)**: `15 passed` integration suites (`83.66%` combined coverage), `tools.prover.run` (`12/12` checks `[PASS]` on PostgreSQL `16.16`, `15` Hypothesis traces x `8` steps, `mutation_detected_leak=True`), `k6` `smoke.js` (`117` reqs, `0.00%` failed, `p95=53.32 ms`), and `make demo` (`orbit_chats=3, vertex_chats=2, guardrail_blocks=1, events_created=540, rated=540, closed_periods=['2026-09', '2026-10', '2026-11'], grafana_ready=True`, `7` dashboards).
   - Evidence: [`ci-verify-highlights.txt`](./ci-verify-highlights.txt), [`ci-containers-highlights.txt`](./ci-containers-highlights.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).
2. **Security Pipeline (`48355481183` on `b33763e`, `conclusion=success`)**:
   - `tools.check_licenses` (`171 packages audited, 0 denied`), `bandit -r apps tools -ll -q` (exit `0`), `pip-audit --strict` (`No known vulnerabilities found`), `gitleaks` (`no leaks found`), `hadolint` (`DL3066 info` only), non-root `aegis` user + no `/bin/sh` or `/bin/bash`, Trivy FS (`uv.lock`: `0` vulnerabilities) & image scan (`136` targets including `debian 13.8`, `0` critical/high fixed CVEs), and Syft SBOM upload (`security-spdx-sbom`, `410,073 bytes`, Artifact ID `16309602057`).
   - Evidence: [`ci-security-highlights.txt`](./ci-security-highlights.txt).
3. **Terraform Pipeline (`48349537592` on `d4567eb`, `conclusion=success`)**:
   - `terraform fmt -check -diff -recursive` + `terraform validate` (`dev` & `demo` valid) + `TFLint v0.66.0` (`tflint-ruleset-aws v0.50.0` across all `6` modules + `2` env stacks) + `Checkov` (**`Passed checks: 356, Failed checks: 0, Skipped checks: 20`** justified suppressions).
   - Evidence: [`ci-terraform-highlights.txt`](./ci-terraform-highlights.txt).
4. **Signed GHCR Release (`48355484599` on tag `v0.11.1` / `b33763e`, `4m03s`, `conclusion=success`)**:
   - Pushed immutable digest `ghcr.io/maniveed/aegis/aegis-api@sha256:5a2815c8f36fefe8578e9a6040ab1d74c44cbe089413509ab83a20188588942f` after Trivy gate (`136` targets, `0` critical/high fixed CVEs).
   - Uploaded `release-spdx-sbom` (`410,827 bytes`, Artifact ID `16309811950`), signed keyless with Cosign OIDC, attested both `spdxjson` and `slsaprovenance1` into GHCR OCI referrers, passed `cosign verify` + `cosign verify-attestation` against Fulcio & transparency log, pulled digest, and verified `/v1/healthz` returned `{"status":"ok"}`.
   - Evidence: [`ci-release-cosign.txt`](./ci-release-cosign.txt).
5. **Gauntlet Pipeline (`48353969685` on `d4567eb`, `2m29s`, `conclusion=success`)**:
   - Executed `48` seeds / `480` attacks / `210` benign probes -> `Baseline ASR=5.4% (95% CI 3.7%-7.8%), HeldOut=7.2%, FPR=0.5%, CrossLeaks=0, p95=501.88ms` -> `Gauntlet regression gate PASSED.` (`phase-09-gauntlet-report`, `11,863 bytes`, Artifact ID `16310391490`).
   - Evidence: [`ci-gauntlet-highlights.txt`](./ci-gauntlet-highlights.txt).

## Scope Notes & Observed Limitations

- **No Live AWS Provisioning / ECS Rollout Executed**: Repository variables `AWS_TERRAFORM_ROLE_ARN` and `AWS_DEPLOY_ROLE_ARN` are unset and no AWS credentials exist in CI, so `terraform apply`, `demo-apply`, and live ECS service updates/rollbacks were not executed against AWS; Terraform verification covers `fmt`, `validate`, `tflint`, and Checkov, while rollback/rotation/lifecycle flows were exercised locally/CI against Testcontainers Postgres & Redis (`tests/integration/test_phase_11_runbooks.py`).
- **PR-Only Diff & Plan Comment Steps**: `oasdiff/oasdiff-action/breaking` in [`ci.yml`](../../../.github/workflows/ci.yml) and PR plan comment posting in [`terraform.yml`](../../../.github/workflows/terraform.yml) only execute on `pull_request` events (`skipped` on direct pushes to `main`).
- **GitHub Attestation Storage Record API on Private Personal Repo**: Prior release tag `v0.11.0` (`48353585822`) failed on `actions/attest-build-provenance` because GitHub disables repository Attestation persistence for user-owned private repos; `v0.11.1` gates `actions/attest-build-provenance` on public repository visibility while always generating and Cosign-verifying OCI SLSA v1.0 provenance and SPDX SBOM attestations in GHCR.
- **Local Workstation Verification Boundary**: Docker is not installed on the local Windows host, so container runtime, Testcontainers (`15 passed`), Trivy, Syft, Cosign, Terraform CLI, `tflint`, Checkov, `k6`, and `make demo` verification ran on GitHub Actions Ubuntu runners while local execution verified `ruff`, `mypy --strict`, `bandit`, `check_migrations`, `export_openapi --check`, `check_licenses` (`173` packages), and `pytest tests/unit -q` (`171 passed`).
