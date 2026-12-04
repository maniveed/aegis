# Phase 00 Evidence — Foundations & Skeleton

## Verified Locally

1. **Lint, Strict Types, and Unit Suite (`make test`)**:
   - Command: `make test` (`uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy apps tests`, `uv run pytest tests/unit`)
   - Result: Passed (`All checks passed!`, `33 files already formatted`, `Success: no issues found in 30 source files`, `7 passed`).
   - Output artifact: [make-test.txt](./make-test.txt)

2. **Structured JSON Logs & RFC 9457 `problem+json` Responses**:
   - Command: live `uvicorn aegis.main:create_app --factory` probed on `/v1/healthz`, `/v1/does-not-exist`, and `/v1/readyz` (degraded without Postgres/Redis).
   - Result: JSON stdout logs contain `request_id` on every HTTP log and dependency check warning; `404` and `503` return `application/problem+json` with stable `ErrorCode` values and zero leaked secrets/tracebacks.
   - Output artifact: [live-api-smoke.txt](./live-api-smoke.txt)

3. **Secret Scanning (`gitleaks` + `pre-commit`)**:
   - Installed `.git/hooks/pre-commit` via `pre-commit install`.
   - Verified `gitleaks git --pre-commit --staged` exits `1` when a temporary synthetic `ghp_...` secret is staged, and `gitleaks dir .` exits `0` (`no leaks found`) on the repository.
   - Output artifact: [gitleaks-block.txt](./gitleaks-block.txt)

4. **ADR-0001**:
   - Recorded technology stack decisions in [0001-tech-stack.md](../../adr/0001-tech-stack.md).

## Pending User Environment / Remote Steps (Not Claimed Complete)

1. **`make up && curl localhost:8000/v1/readyz` (200 healthy) and `tests/integration/test_readyz_containers.py`**:
   - Blocked locally because WSL2 and Docker Desktop are not yet installed on this Windows host (`IsAdmin: False`).
   - Once Docker Desktop is installed and running, execute:
     - `make up`
     - `curl http://localhost:8000/v1/readyz`
     - `uv run pytest tests/integration`

2. **GitHub Actions CI v0 on an Empty PR (`.github/workflows/ci.yml`)**:
   - Workflow file is committed/ready and matches local `make test`, but has not run on GitHub Actions yet because no remote repository is configured.
   - Local equivalent verified: `make test` passes cleanly, and adding a temporary failing unit test turned `pytest tests/unit` red (`exit 1`) before cleanup.
