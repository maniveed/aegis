# AEGIS Verification & Evidence Index (By Claim)

Every architectural claim in the root [`README.md`](../../README.md) maps directly to committed reports, HTML/JSON outputs, and automated CI checks in `docs/evidence/`.

## 1. Defense-in-Depth Tenant Isolation & Cryptographic Shredding

- **Claim**: Zero cross-tenant disclosures across SQL, pooled connections, composite FKs, API IDOR, ciphertext transplants, live `/v1/events` SSE, and full-attack ablations (even with all LLM guardrails switched off), plus automated `MUTATION_DROP_RLS` verification catching un-enforced migrations.
- **Reports & Artifacts**:
  - Isolation Prover latest report (`12/12` checks on PostgreSQL `16.16`, `19` `app.*` tables): [`phase-11/prover-report.json`](./phase-11/prover-report.json) | [`prover-report.html`](./phase-11/prover-report.html)
  - Defense-in-depth architecture notes: [`phase-02/isolation-layers.md`](./phase-02/isolation-layers.md) | [`phase-02/README.md`](./phase-02/README.md)
  - RBAC `7`-role / `91`-cell permission matrix proof: [`phase-01/permission-matrix.txt`](./phase-01/permission-matrix.txt) | [`phase-01/README.md`](./phase-01/README.md)
  - Migration RLS AST + runtime role audit (`9` migrations, `19` `app.*` tables): `python -m tools.check_migrations` ([`ci-verify-highlights.txt`](./phase-11/ci-verify-highlights.txt))

## 2. Fail-Closed Air-Gapped PII Protection

- **Claim**: `0` leaked PII tokens across `5,000` Hypothesis property test examples (`RecordingProvider`, spans, logs, embeddings) and `340/340` entities detected at `100.00%` Precision / `100.00%` Recall / `100.00%` F1 across `380` benchmark sentences (`12` entity classes incl. Aadhaar Verhoeff, PAN, IFSC, UPI).
- **Reports & Artifacts**:
  - PII Eval summary, `5,000`-example proof & captured provider payload redaction: [`phase-04/README.md`](./phase-04/README.md) | [`phase-04/provider-payload-capture.txt`](./phase-04/provider-payload-capture.txt)
  - Latest CI PII benchmark readout (`MICRO_TOTAL 340/340`, `100.00%`): [`phase-11/ci-verify-highlights.txt`](./phase-11/ci-verify-highlights.txt)

## 3. Layered Prompt-Injection Guardrails (`L0`–`L5`) & The Gauntlet Red-Team Suite

- **Claim**: `48` YAML seeds expanded via `10` mutators (`480` attacks) + `210` benign look-alikes reduce `MockLLMProvider(mode="vulnerable")` Attack Success Rate from **`65.0%` (`all_off`) -> `5.4%` (`baseline`, 95% Wilson CI `3.7%–7.8%`)** with **`0.5%` benign FPR (`1/210`)**, **`0` cross-tenant disclosures across all `8` ablations**, tuned vs held-out generalization (`4.3%` vs `7.2%`), and **`+1.25 ms` added p95 latency** in CI (`+14.071 ms` in full standalone L0–L5 benchmark).
- **Reports & Artifacts**:
  - Full Gauntlet report (per-category, ablations, slipped-case appendix): [`gauntlet/REPORT.md`](./gauntlet/REPORT.md) | [`gauntlet/report.json`](./gauntlet/report.json) | [`gauntlet/report.html`](./gauntlet/report.html)
  - Standalone guardrails microbenchmark & phase summary: [`phase-05/guardrails-latency-bench.txt`](./phase-05/guardrails-latency-bench.txt) | [`phase-05/README.md`](./phase-05/README.md)
  - CI Gauntlet regression run highlight: [`phase-11/ci-gauntlet-highlights.txt`](./phase-11/ci-gauntlet-highlights.txt) | [`phase-09/README.md`](./phase-09/README.md)

## 4. Integer Micro-USD Cost Engine, Largest-Remainder Allocation & Statements

- **Claim**: Zero floating-point arithmetic inside `apps/api/aegis/cost/` (AST-verified), exact micro-USD shared pool allocation (`1_000_003` prime pool invariant `sum(shares) == pool_micros`), idempotent outbox rating, budget `402`/model-degrade enforcement, deterministic PDF monthly close (`pypdf`-verified), `finance_viewer` cost-only isolation, and `$0.025573 / 1k` real ledger load cost (`3,301` rated events).
- **Reports & Artifacts**:
  - Phase 06 cost verification & Testcontainers log: [`phase-06/README.md`](./phase-06/README.md) | [`phase-06/ci-cost-output.txt`](./phase-06/ci-cost-output.txt)
  - Live ledger cost under load: [`load/REPORT.md`](./load/REPORT.md)

## 5. Zero-PII Observability, Trace Exemplars & Proven Alerts

- **Claim**: W3C `traceparent` outbox propagation across async worker/rating tasks, fail-closed span/log scrubbing, OpenMetrics `TraceID` exemplars, `7` provisioned Grafana dashboards, and `8/8` Section 4.2 alerts proven to fire via real `prom/prometheus:v2.55.1` + `prom/alertmanager:v0.27.0` containers.
- **Reports & Artifacts**:
  - Proven alerts proof bundle & Phase 07 summary: [`phase-07/alerts-proof.json`](./phase-07/alerts-proof.json) | [`phase-07/README.md`](./phase-07/README.md)
  - Compose provisioned `7` Grafana dashboards verification: [`phase-11/ci-containers-highlights.txt`](./phase-11/ci-containers-highlights.txt)

## 6. Hardening, Noisy-Neighbor Fairness, Chaos Resilience & WORM Audit

- **Claim**: Atomic Redis Lua multi-bucket limiter degrading safely to local fallback when Redis pauses, `<10%` noisy-neighbor Vertex `p99` shift under controlled Testcontainers `10x` flood, `Idempotency-Key` zero double-charge, and tamper-pinpointing SHA-256 hash chain + WORM Merkle anchors.
- **Reports & Artifacts**:
  - Phase 08 chaos & Merkle tamper evidence: [`phase-08/README.md`](./phase-08/README.md) | [`phase-08/ci-hardening-chaos-output.txt`](./phase-08/ci-hardening-chaos-output.txt)

## 7. k6 Load Testing, Profiling & Before/After Bottleneck Optimization

- **Claim**: Across `8` k6 scenarios on `2 vCPU` Compose, tuning workers (`4` `uvloop` workers), pruned `FastSpacyNlpEngine`, single-CTE hybrid RRF (`6 -> 1` SQL round-trips), DEK/KEK caching, and early SSE session release cut `baseline p95` **`15,000.84 ms -> 196.38 ms`** (`-98.7%`, `0.00%` errors), doubled saturation knee **`7.4 -> 16.1 RPS`**, scaled SSE streaming **`43/200 -> 200/200`**, eliminated `spike` timeouts (`98.87%` clean `429` at `6.07 ms` p95), and kept soak RSS flat (`1,605.9 -> 1,609.8 MB`).
- **Reports & Artifacts**:
  - Comparative Before/After Report + SVG charts: [`load/REPORT.md`](./load/REPORT.md) | [`load/report.json`](./load/report.json) | [`load/report.html`](./load/report.html) | [`phase-10/README.md`](./phase-10/README.md)

## 8. Supply-Chain Security, Signed Containers, Zero-NAT Terraform & Operational Runbooks

- **Claim**: Shell-less `UID 10001` digest-pinned container passing `bandit`, `pip-audit`, `gitleaks`, `check_licenses`, and Trivy (`0` critical/high fixed CVEs across `136` image targets), keyless OIDC Cosign signed GHCR releases with SPDX SBOM + SLSA v1.0 provenance, `Checkov` (`356 passed, 0 failed`), and verified operational runbooks + `make demo`.
- **Reports & Artifacts**:
  - Phase 11 delivery & CI summary: [`phase-11/README.md`](./phase-11/README.md) | [`phase-11/ci-security-highlights.txt`](./phase-11/ci-security-highlights.txt) | [`phase-11/ci-terraform-highlights.txt`](./phase-11/ci-terraform-highlights.txt) | [`phase-11/ci-release-cosign.txt`](./phase-11/ci-release-cosign.txt)
  - Phase 12 packaging & `v1.0.0` verification: [`phase-12/README.md`](./phase-12/README.md)

## Complete Phase Index (`00`–`12`)

- [`phase-00`](./phase-00/README.md) | [`phase-01`](./phase-01/README.md) | [`phase-02`](./phase-02/README.md) | [`phase-03`](./phase-03/README.md) | [`phase-04`](./phase-04/README.md) | [`phase-05`](./phase-05/README.md) | [`phase-06`](./phase-06/README.md) | [`phase-07`](./phase-07/README.md) | [`phase-08`](./phase-08/README.md) | [`phase-09`](./phase-09/README.md) | [`phase-10`](./phase-10/README.md) | [`phase-11`](./phase-11/README.md) | [`phase-12`](./phase-12/README.md)
