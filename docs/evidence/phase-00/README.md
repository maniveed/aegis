# Phase 00 Evidence — Foundations & Skeleton

## Verified Locally & on GitHub Actions (`ubuntu-latest`)

1. **`make up && curl localhost:8000/v1/readyz` & Testcontainers (`ubuntu-latest` CI)**:
   - Verified in GitHub Actions runs [`47323697203`](https://github.com/maniveed/aegis/actions/runs/47323697203) (`main`) and [`47326506598`](https://github.com/maniveed/aegis/actions/runs/47326506598) (`PR #1`).
   - `uv run pytest -v tests/integration` passed (`1 passed`: real `pgvector/pgvector:pg16` + `redis:7-alpine` containers, Alembic `0001_baseline` applied, `/v1/readyz` returned `200`).
   - `make up` booted `postgres`, `redis`, `migrate`, `api`, and `worker`; `curl http://localhost:8000/v1/readyz` returned `{"status":"ready","checks":{"postgres":"ok","redis":"ok"}}`.
   - Captured log summary: [ci-runs.txt](./ci-runs.txt)

2. **PR CI Green on Empty PR & Red on Deliberate Failure (`maniveed/aegis#1`)**:
   - Empty commit on `ci-pr-check` (`60261cd`) passed all CI jobs green: run [`47326506598`](https://github.com/maniveed/aegis/actions/runs/47326506598).
   - Deliberate failing test (`522991a`) turned CI red at `Run unit tests` (`exit code 1`): run [`47326820068`](https://github.com/maniveed/aegis/actions/runs/47326820068).
   - Temporary test PR `#1` and branch `ci-pr-check` were closed and deleted cleanly afterward.
   - Local equivalent (`make test`): [make-test.txt](./make-test.txt)

3. **Structured JSON Logs (`request_id`) & RFC 9457 `problem+json` Responses**:
   - Verified locally against live `uvicorn` ([live-api-smoke.txt](./live-api-smoke.txt)) and in the Compose `api-1` container logs ([ci-runs.txt](./ci-runs.txt)): every request emits single-line JSON logs containing `request_id`, and `404` / `503` responses serialize as `application/problem+json` with stable `ErrorCode` values.

4. **Secret Scanning (`gitleaks` + `pre-commit`)**:
   - Installed `.git/hooks/pre-commit` via `pre-commit install`.
   - Verified `gitleaks git --pre-commit --staged` exits `1` when staging a temporary synthetic `ghp_...` token, and `gitleaks dir .` / CI `gitleaks git` exit `0` (`no leaks found`).
   - Output artifact: [gitleaks-block.txt](./gitleaks-block.txt)

5. **ADR-0001**:
   - Recorded technology stack decisions in [0001-tech-stack.md](../../adr/0001-tech-stack.md).

## Environment Note

- Local Windows Docker Desktop installation remains deferred because WSL2 (`VirtualMachinePlatform`) requires a Windows reboot (`Docker Desktop Installer.exe` exited `8` prior to reboot). All Docker Compose and Testcontainers checks were executed on real Linux Docker runners in GitHub Actions `ubuntu-latest` instead.
