# AEGIS Documentation Index

Central navigation for architecture, threat modeling, API contracts, runbooks, evidence reports, and interview/demo guides.

## Core Architecture & Threat Modeling

- **Repository Overview & Claims Table**: [`README.md`](../README.md)
- **Architecture Diagram (SVG)**: [`docs/assets/architecture.svg`](./assets/architecture.svg)
- **Original Design Blueprint**: [`AEGIS_Architecture_Blueprint.pdf`](../AEGIS_Architecture_Blueprint.pdf)
- **Complete Project & Architecture Handbook (PDF)**: [`AEGIS_Complete_Project_Guide.pdf`](./AEGIS_Complete_Project_Guide.pdf) (`tools/export_project_pdf.py`)
- **Threat Model (Threats T1–T14 Mapped to Code & Tests)**: [`docs/threat-model.md`](./threat-model.md)
- **Defense-in-Depth Isolation Layers Diagram**: [`docs/evidence/phase-02/isolation-layers.md`](./evidence/phase-02/isolation-layers.md)
- **Keycloak Login & JIT Sequence**: [`docs/evidence/phase-01/login-sequence.md`](./evidence/phase-01/login-sequence.md)

## Architecture Decision Records (`docs/adr/`)

| ADR | Topic | Link |
| --- | --- | --- |
| `ADR-0001` | Core Python, FastAPI, PostgreSQL, Redis & Compose Stack | [`0001-tech-stack.md`](./adr/0001-tech-stack.md) |
| `ADR-0002` | 7-Role RBAC & OIDC/API Key Auth Model | [`0002-rbac-roles-and-auth-model.md`](./adr/0002-rbac-roles-and-auth-model.md) |
| `ADR-0003` | PostgreSQL Roles, `FORCE RLS` & AES-256-GCM Key Envelope | [`0003-rls-roles-and-crypto-design.md`](./adr/0003-rls-roles-and-crypto-design.md) |
| `ADR-0004` | LLM Gateway Router, Hybrid RRF RAG & Celery Ingestion | [`0004-llm-gateway-rag-and-ingestion-design.md`](./adr/0004-llm-gateway-rag-and-ingestion-design.md) |
| `ADR-0005` | Air-Gapped Presidio PII Engine & Reversible Surrogate Vault | [`0005-presidio-pii-engine-and-vault-design.md`](./adr/0005-presidio-pii-engine-and-vault-design.md) |
| `ADR-0006` | Layered Guardrails (`L0`–`L5`), Canary Directory & Signed YAML Policies | [`0006-layered-guardrails-l0-to-l5-and-signed-policies.md`](./adr/0006-layered-guardrails-l0-to-l5-and-signed-policies.md) |
| `ADR-0007` | Integer Micro-USD Cost Ledger, Outbox & Monthly Close | [`0007-integer-micro-usd-ledger-outbox-budgets-and-monthly-close.md`](./adr/0007-integer-micro-usd-ledger-outbox-budgets-and-monthly-close.md) |
| `ADR-0008` | OpenTelemetry Scrubbing, OpenMetrics Exemplars, Alerts & SSE Bus | [`0008-otel-redaction-exemplars-alerts-and-events-stream.md`](./adr/0008-otel-redaction-exemplars-alerts-and-events-stream.md) |
| `ADR-0009` | Rate Limiting, WFQ Scheduling, Merkle WORM Audit & Chaos Resilience | [`0009-rate-limiting-wfq-merkle-audit-and-hardening.md`](./adr/0009-rate-limiting-wfq-merkle-audit-and-hardening.md) |
| `ADR-0010` | The Gauntlet Red-Team Corpus, Layer Ablations & CI Regression Gate | [`0010-gauntlet-redteam-corpus-ablation-and-gate.md`](./adr/0010-gauntlet-redteam-corpus-ablation-and-gate.md) |
| `ADR-0011` | k6 Load Benchmarking, Profiling & Compose Optimizations | [`0011-load-testing-and-performance-tuning.md`](./adr/0011-load-testing-and-performance-tuning.md) |
| `ADR-0012` | Hardened Shell-Less Containers, Multi-Gate CI/CD & Zero-NAT Terraform | [`0012-containers-cicd-and-terraform-delivery.md`](./adr/0012-containers-cicd-and-terraform-delivery.md) |
| `ADR-0013` | `v1.0.0` Packaging, Claims-to-Proof Invariants & OSS Hygiene | [`0013-packaging-versioning-and-public-proof-index.md`](./adr/0013-packaging-versioning-and-public-proof-index.md) |

## API Contract, Evidence, Operations & Interviews

- **API Reference & Versioning Policy**: [`docs/api/README.md`](./api/README.md) | [`openapi.json`](./api/openapi.json)
- **Evidence Indexed by Engineering Claim**: [`docs/evidence/README.md`](./evidence/README.md)
- **Operational Runbooks (`docs/runbooks/`)**:
  - [`deploy.md`](./runbooks/deploy.md) — Signed GHCR deploy & post-deploy health/audit checklist
  - [`rollback.md`](./runbooks/rollback.md) — ECS task rollback, Alembic downgrade & Prover safety gate
  - [`key-rotation.md`](./runbooks/key-rotation.md) — Zero-downtime tenant DEK version rotation & KMS schedule
  - [`tenant-lifecycle.md`](./runbooks/tenant-lifecycle.md) — Onboarding, RBAC setup, offboarding & crypto-shredding
  - [`canary-incident-response.md`](./runbooks/canary-incident-response.md) — Triage for `CanaryTripped` & `CrossTenantRlsViolation`
- **AWS Infrastructure Guide (`ap-south-1`, Zero-NAT)**: [`ops/terraform/README.md`](../ops/terraform/README.md)
- **5-Moment Demo Walkthrough Script & Live Recordings**: [`docs/demo/SCRIPT.md`](./demo/SCRIPT.md) · [`demo-3min.mp4`](./assets/demo-3min.mp4) (`192.67s`) · [`demo-60s.gif`](./assets/demo-60s.gif) (`64.13s`)
- **Resume Bullets, Interview Q&A & Gauntlet Write-Up**: [`docs/interview-and-resume.md`](./interview-and-resume.md)
