# ADR-0001: Core Technology Stack Decisions

- **Status**: Accepted
- **Date**: 2026-12-04
- **Phase**: Phase 00 — Foundations & skeleton

## Context

AEGIS requires a multi-tenant AI gateway that demonstrates production ownership across strict tenant isolation, PII protection, prompt-injection guardrails, accounting-grade cost attribution, OpenTelemetry observability, load testing, and reproducible infrastructure-as-code. Every architectural decision must keep local development and CI self-contained (zero required external API keys or paid SaaS accounts).

## Decisions

1. **API Runtime (`Python 3.12`, `FastAPI`, `Pydantic v2`, `pydantic-settings`)**:
   - Chosen for native async and Server-Sent Events (SSE) streaming, typed contracts generating OpenAPI 3.1 schemas automatically, single validated `Settings` configuration, and alignment with the Python AI/PII ecosystem.
   - Rejected: Flask (lacks native async and typed schema generation).

2. **Package & Environment Management (`uv` + `uv.lock`)**:
   - Chosen for deterministic lockfile resolution, fast virtual environment creation, and explicit Python 3.12 pinning independent of host system Python.

3. **Database & Vector Store (`PostgreSQL 16` + `pgvector`)**:
   - Chosen because Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`) is native to PostgreSQL and keeping relational + vector data in one engine gives a single, provable tenant isolation boundary.
   - Rejected: Separate vector database (introduces a second isolation boundary to prove).

4. **Data Access & Migrations (`SQLAlchemy 2 async`, `asyncpg`, `Alembic`)**:
   - Chosen for explicit transaction boundaries required by transaction-local `set_config('app.tenant_id', ..., true)` and schema/migration linting hooks.
   - Rejected: ORMs that obscure explicit transaction lifecycle.

5. **Cache, Rate Limits & Streams (`Redis 7`)**:
   - Chosen for atomic Lua token-bucket scripts across horizontally scaled API instances and Redis Streams for tenant-scoped pipeline events.
   - Rejected: In-process rate limiters (break beyond a single replica).

6. **Async Workers (`Celery` + Redis broker)**:
   - Chosen for mature retry/DLQ semantics and periodic scheduling (beat) for document ingestion, cost rating, monthly close, and audit anchoring.
   - Rejected: Hand-rolled cron scripts.

7. **Identity (`OIDC`: Keycloak in dev/CI, Amazon Cognito on AWS)**:
   - Chosen so the API acts as a pure OIDC resource server with identical JWT validation code locally and in AWS, changing only issuer/JWKS configuration.
   - Rejected: Paid IdPs that cannot run offline in CI.

8. **Sensitive-Data Protection & Injection Classifier (`Microsoft Presidio` + `ONNX Runtime`)**:
   - Chosen so PII detection/tokenization and ML injection scoring run in-process on CPU with deterministic behavior and zero outbound data sharing.
   - Rejected: Cloud DLP APIs and LLM-as-judge on the hot path.

9. **Observability (`OpenTelemetry`, `Prometheus`, `Tempo`, `Loki`, `Grafana`, `Alertmanager`)**:
   - Chosen for vendor-neutral OTLP pipelines with trace exemplars connecting metrics, traces, and structured logs.
   - Rejected: Paid APM services.

10. **Testing, Load & Delivery (`pytest`, `Hypothesis`, `Testcontainers`, `Schemathesis`, `k6`, `Docker`, `GitHub Actions`, `Terraform` on AWS `ap-south-1`)**:
    - Isolation tests run against real PostgreSQL via Testcontainers (never mocked databases); Terraform targets ECS Fargate in `ap-south-1` with keyless GitHub OIDC deploys and cosign-signed container images.

## Consequences

- Local development requires Docker (PostgreSQL 16 + pgvector, Redis 7, and later Keycloak/observability stack) and Python 3.12 via `uv`.
- All configuration enters strictly through `apps/api/aegis/core/config.py` (`pydantic-settings`); no module reads `os.environ` directly.
- Later refinements (such as role definitions and RLS auth-lookup helpers) will be recorded in subsequent ADRs (`0002+`).
