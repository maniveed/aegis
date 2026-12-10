# AEGIS — Hardened Multi-Tenant AI Gateway (`v1.0.0`)

**AEGIS** is a multi-tenant enterprise AI API gateway in Python/FastAPI that lets competing tenants share a single LLM, RAG, and observability backend while guaranteeing at PostgreSQL and cryptographic boundaries that Tenant A can never access Tenant B's data—even if all prompt guardrails are turned off—and attributing every request, token, and shared pool cost to integer micro-dollars (`$0.000001`). Every quantitative claim below is backed by an automated test suite, mutation probe, benchmark report, or signed CI pipeline run in [`docs/evidence/`](./docs/evidence/README.md).

![AEGIS Architecture Overview](./docs/assets/architecture.svg)

---

## Quick Start (`make demo`, `< 10 min`)

Prerequisites: Docker Engine + Docker Compose v2 (`2+ vCPU`, `4+ GiB RAM`) and [`uv`](https://docs.astral.sh/uv/). Zero external LLM API keys or cloud accounts required (`MockLLMProvider` is the default).

```bash
git clone https://github.com/maniveed/aegis.git && cd aegis
uv sync --frozen
make demo
```

On Windows PowerShell (with Docker Desktop running), use [`start-all.ps1`](./start-all.ps1) directly:

```powershell
.\start-all.ps1            # Boot full stack, wait for readiness, and seed 90d demo data (`-Stop` tears down)
```

Once `Demo ready: ... grafana_ready=True` appears:

- **Grafana (`7` provisioned dashboards)**: `http://localhost:3000` (`admin` / `admin`)
- **Swagger UI (`OpenAPI 3.1.0`, `48` operations)**: `http://localhost:8000/v1/docs`
- **Verify all `5` live demo moments (tenants, injection `422`, canary tripwire, cost ledger, trace exemplars)**:
  ```bash
  uv run python -m tools.seed.demo_walkthrough
  ```
- **Run static + unit suite / tear down**: `make test` | `make down`

> **3-Minute Demo Script**: See [`docs/demo/SCRIPT.md`](./docs/demo/SCRIPT.md) for the beat-by-beat screen-capture walkthrough covering colliding tenants, blocked injection, canary tripwire, FinOps cost dashboard, and `TraceID` exemplar -> Tempo -> Loki log correlation.

### Live 5-Moment Demo Recording (Compose + OTel + Tempo + Loki + Grafana)

![AEGIS 60s Live 5-Moment Demo Preview](./docs/assets/demo-60s.gif)

- **Full 3-Minute Walkthrough MP4 (`192.67s`, `1280x720` H.264)**: [`docs/assets/demo-3min.mp4`](./docs/assets/demo-3min.mp4)
- **60s Highlight Preview GIF (`64.13s`, `800x450`)**: [`docs/assets/demo-60s.gif`](./docs/assets/demo-60s.gif)
- **Verified Capture Manifest (`Record Demo Video` run `48483837551`)**: [`docs/assets/demo-recording-manifest.json`](./docs/assets/demo-recording-manifest.json)
- **Automated Playwright + `ffmpeg` Recorder**: [`tools/seed/record_demo.py`](./tools/seed/record_demo.py) ([`.github/workflows/demo-record.yml`](./.github/workflows/demo-record.yml))

---

## Claims -> Proof -> How to Re-Run

| Engineering Claim | Measured Result | Committed Proof Artifact | Re-Run Command |
| --- | --- | --- | --- |
| **DB & Crypto Tenant Isolation** | `12/12` Prover checks PASS across `19` `app.*` tables (`FORCE RLS`, `NOBYPASSRLS`), `15x8` Hypothesis state machine, `MUTATION_DROP_RLS` fails loudly | [`prover-report.json`](./docs/evidence/phase-11/prover-report.json) / [`.html`](./docs/evidence/phase-11/prover-report.html) | `make prover` |
| **Isolation When Guardrails Fail** | **`0` cross-tenant disclosures** across `480` attacks even with all guardrails OFF (`all_off` ASR `65.0%`) | [`gauntlet/REPORT.md`](./docs/evidence/gauntlet/REPORT.md) | `python -m tools.gauntlet.cli verify --baseline docs/evidence/gauntlet/report.json` |
| **Air-Gapped PII Zero-Leak** | **`0` leaks** across `5,000` Hypothesis property cases; **`100.00%`** P / R / F1 (`340/340` entities across `380` sentences, `12` tags incl. Aadhaar/PAN/UPI) | [`phase-04/README.md`](./docs/evidence/phase-04/README.md) / [`ci-verify`](./docs/evidence/phase-11/ci-verify-highlights.txt) | `python -m tools.eval.pii_eval` |
| **Prompt-Injection Defense (`L0`–`L5`)** | ASR reduced **`65.0% -> 5.4%`** (`95%` Wilson CI `3.7%–7.8%`), `0.5%` benign FPR (`1/210`), `+1.25 ms` CI guard p95 (`+14.071 ms` full bench) | [`gauntlet/report.json`](./docs/evidence/gauntlet/report.json) / [`phase-05`](./docs/evidence/phase-05/guardrails-latency-bench.txt) | `python -m tools.eval.guardrails_bench` |
| **Integer Micro-USD Ledger** | Zero floats (AST-enforced), exact prime pool allocation (`1_000_003` micros), deterministic PDF statements, **`$0.025573 / 1k` reqs** | [`phase-06/README.md`](./docs/evidence/phase-06/README.md) / [`load/REPORT.md`](./docs/evidence/load/REPORT.md) | `pytest tests/integration/test_cost_and_budgets.py` |
| **Observability & Proven Alerts** | **`8/8`** alerts proven firing via `prom/prometheus:v2.55.1` + `prom/alertmanager:v0.27.0`; `7` Grafana boards + OpenMetrics `TraceID` exemplars | [`alerts-proof.json`](./docs/evidence/phase-07/alerts-proof.json) / [`phase-07/README.md`](./docs/evidence/phase-07/README.md) | `python -m tools.prove_alerts` |
| **Load & Bottleneck Optimization** | `baseline p95`: **`15,000.84 ms -> 196.38 ms`** (`-98.7%`, `0.00%` errs), knee **`7.4 -> 16.1 RPS`**, SQL trips `6 -> 1`, `200/200` SSE streams, spike `98.87%` clean `429`, soak RSS `+0.24%` | [`load/REPORT.md`](./docs/evidence/load/REPORT.md) / [`load/report.html`](./docs/evidence/load/report.html) | `make loadtest` |
| **Signed Container & AWS Terraform** | Shell-less `UID 10001` digest-pinned image, Trivy `0` crit/high fixed CVEs (`136` targets), keyless Cosign OIDC + SPDX + SLSA v1.0 (`v1.0.0`), Checkov **`356 passed / 0 failed`** | [`phase-11/README.md`](./docs/evidence/phase-11/README.md) / [`phase-12/README.md`](./docs/evidence/phase-12/README.md) | `make tf-lint && make tf-plan` |

---

## Documentation Hub (`docs/`)

- **Master Docs Index**: [`docs/README.md`](./docs/README.md)
- **Threat Model (`T1`–`T14`)**: [`docs/threat-model.md`](./docs/threat-model.md)
- **API Reference (`40` paths, `48` ops)**: [`docs/api/README.md`](./docs/api/README.md) | [`openapi.json`](./docs/api/openapi.json)
- **Architecture Decision Records (`ADR-0001`–`ADR-0013`)**: [`docs/adr/0001-tech-stack.md`](./docs/adr/0001-tech-stack.md) ... [`0013`](./docs/adr/0013-packaging-versioning-and-public-proof-index.md)
- **Operational Runbooks**: [`deploy`](./docs/runbooks/deploy.md) · [`rollback`](./docs/runbooks/rollback.md) · [`key-rotation`](./docs/runbooks/key-rotation.md) · [`tenant-lifecycle`](./docs/runbooks/tenant-lifecycle.md) · [`canary-incident-response`](./docs/runbooks/canary-incident-response.md)
- **AWS Infrastructure (`ap-south-1` Zero-NAT)**: [`ops/terraform/README.md`](./ops/terraform/README.md)
- **Evidence Indexed by Claim**: [`docs/evidence/README.md`](./docs/evidence/README.md)
- **Resume Bullets, Q&A & Gauntlet Write-Up**: [`docs/interview-and-resume.md`](./docs/interview-and-resume.md)

---

## Key Commands

- `make test`: Run `ruff check .`, `ruff format --check .`, `mypy --strict`, and unit tests.
- `make test-int`: Run Testcontainers suite (Keycloak + Postgres + Redis + Prometheus + Alertmanager + Isolation Prover).
- `make demo` / `uv run python -m tools.seed.demo_walkthrough`: Boot Compose observability stack, seed colliding `90d` tenants, and verify all `5` demo walkthrough moments.
- `make prover`: Run `python -m tools.prover.run` against ephemeral PostgreSQL `16` and emit HTML/JSON evidence reports.
- `python -m tools.prove_alerts` / `python -m tools.eval.pii_eval` / `python -m tools.eval.guardrails_bench`: Verify alerts, PII accuracy, and per-layer latency tax.
- `python -m tools.gauntlet.cli run --verify-weakened-fails`: Run full `480`-attack + `210`-benign Gauntlet ablation + rule-weakening gate.
- `make loadtest` / `make openapi` / `make tf-lint && make tf-plan` / `make cloud-down`: Run k6 load suite, regenerate OpenAPI schema, lint/validate Terraform, or destroy AWS dev stack.
- `uv run python -m aegis.cli audit verify`: Recompute per-tenant SHA-256 hash chains and verify anchored WORM Merkle roots.

---

## Phased Build Summary (`phase-00-done` .. `phase-12-done`)

- **Phases `00`–`02` (Foundation, Auth, Isolation Core)**: FastAPI `/v1`, RFC 9457 problems, Keycloak 26 OIDC, 7-role RBAC (`91` matrix cells), `aegis_app NOBYPASSRLS` + `FORCE RLS` across `app.*`, AES-256-GCM DEKs, `tools/prover` ([`phase-02`](./docs/evidence/phase-02/README.md)).
- **Phases `03`–`05` (RAG, Air-Gapped PII, Layered Guardrails)**: `Mock`/`Gemini`/`Ollama`/`OpenAI` router, `pgvector` HNSW + FTS hybrid search, Presidio Indian/enterprise recognizers + surrogate vault, `L0`–`L5` normalizer/rules/ONNX/spotlighting/L4 PDF quarantine/64-token streaming canary guard ([`phase-05`](./docs/evidence/phase-05/README.md)).
- **Phases `06`–`08` (Micro-USD Cost, Telemetry, Hardening)**: Zero-float integer cost ledger + largest-remainder allocation + PDF statements, OTel span/log scrub + OpenMetrics exemplars + `8/8` alerts + `/v1/events` SSE, Redis Lua limiter, WFQ scheduler, WORM Merkle anchors, chaos suite ([`phase-08`](./docs/evidence/phase-08/README.md)).
- **Phases `09`–`12` (Gauntlet, Load Tuning, Delivery, Packaging)**: `480`-attack red-team suite (`65.0% -> 5.4%` ASR, `0` leaks), `8` k6 scenarios (`15,000.84 -> 196.38 ms` p95), shell-less Cosign-signed containers + Checkov `356/0` Terraform + 5 tested runbooks, and `v1.0.0` packaging ([`phase-12`](./docs/evidence/phase-12/README.md)).

---

## Known Limitations

- **Synthetic Corpus & Mock LLM Default**: Default CI/demo runs execute against synthetic clinic/banking documents and deterministic `MockLLMProvider` (`echo` / `vulnerable`); live external provider latency, real LLM jailbreak probabilities, and external billing APIs will differ and should be measured separately.
- **No Unattended Live AWS Provisioning**: `AWS_TERRAFORM_ROLE_ARN` and `AWS_DEPLOY_ROLE_ARN` are unset in this repo's CI variables, so Terraform is verified via `fmt`, `validate`, `TFLint`, and Checkov (`356/0`) rather than live `terraform apply` or live ECS Fargate rollouts. Single-region `ap-south-1` deployment assumes AWS AZ availability and has no automated cross-region disaster failover.
- **Embedding Inversion Residual Risk**: `pgvector` embeddings stored in `app.chunks` remain unencrypted to permit HNSW cosine search (`T13` in [`docs/threat-model.md`](./docs/threat-model.md)); protection relies on `FORCE RLS`, `aegis_app NOBYPASSRLS`, L4 ingest quarantine, and omitting raw embeddings from every HTTP response.
- **Prompt Injection Bounded, Not "Solved"**: Baseline L0–L5 reduces Gauntlet ASR to `5.4%` (`26/480`, concentrated in `leetspeak` obfuscation on `data_exfiltration`); defense relies on L6 RLS/crypto to ensure bypasses cannot disclose peer-tenant data.
- **Noisy-Neighbor Tail on 2-vCPU Compose**: Under controlled concurrency with simulated LLM I/O, Tenant B `p99` shifts `< 10%`; on shared 2-vCPU Compose runners (`noisy_neighbor.js`), CPU contention across `4` API workers, Postgres, Redis, and k6 produced `+717.15%` burst-window `p99` shift despite `587` HTTP `429` throttling responses ([`load/REPORT.md`](./docs/evidence/load/REPORT.md)).
- **Automated Headless Browser Demo Capture**: Because Docker CLI is absent on the local Windows authoring workstation, [`demo-3min.mp4`](./docs/assets/demo-3min.mp4) and [`demo-60s.gif`](./docs/assets/demo-60s.gif) were captured via Playwright Chromium + `ffmpeg` ([`record_demo.py`](./tools/seed/record_demo.py)) against the live `docker compose --profile full` observability stack in `ubuntu-24.04` GitHub Actions (`48483837551`), rather than an interactive desktop OBS narration; `make demo` reproduces the identical stack locally on any Docker host per [`docs/demo/SCRIPT.md`](./docs/demo/SCRIPT.md).
- **Not Formally Audited**: Controls align cleanly with SaaS isolation and FinOps best practices, but the repository does not carry third-party SOC 2 or HIPAA certification.
