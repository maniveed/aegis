# Phase 06 Evidence — Metering & Cost Engine

- **Tag**: `phase-06-done`
- **Implementation Commit**: `c43f0e2` (GitHub Actions CI run `48037449798`)
- **ADR**: [`docs/adr/0007-integer-micro-usd-ledger-outbox-budgets-and-monthly-close.md`](../../adr/0007-integer-micro-usd-ledger-outbox-budgets-and-monthly-close.md)

## Implemented Scope

- **Integer Micro-USD Cost Engine (`apps/api/aegis/cost/`)**:
  - **AST-Enforced Zero-Float Accounting (`tests/unit/test_cost_engine.py`)**: Zero `float` literals, zero `float` identifiers, and zero `/` (`ast.Div`) divisions anywhere inside `apps/api/aegis/cost/`.
  - **Rating & Outbox (`rating.py`)**: Ceiling integer token rating (`compute_token_cost_micros`) via effective-dated `platform.fn_lookup_price_book`, transactional `INSERT`-only outbox (`app.usage_events`, unique on `(tenant_id, request_id)`), idempotent background rating into `app.cost_ledger` (`uq_cost_ledger_charge_event`), and immutable signed `adjustment` rows referencing `adjusts_ledger_id`.
  - **Largest-Remainder Allocator (`allocator.py`)**: Exact integer weighted allocation (`requests`, `cpu_ms`, `stored_mib`, `tokens`) breaking ties deterministically by `(-remainder, str(tenant_id))` so `sum(shares) == pool_micros` holds identically across any ordering.
  - **Redis Hot-Path Budgets (`budgets.py`, Stage 5 `RateBudgetGateStage`)**: Reads Redis key `aegis:budget:spend:{tenant_id}:{YYYY-MM}`, reconciles cleanly against `app.cost_ledger` + unrated outbox events on cache miss or threshold crossings, records an `80%` threshold alert once per billing period (`budget.threshold_80` + `platform.cost_alerts`), and at `100%` either persists an independent committed `budget.exceeded` alert before raising HTTP `402 BUDGET_EXCEEDED` or rewrites `ctx.model_alias` to `degrade_model_alias`.
  - **Anomaly Detector & Provider Reconciliation (`anomaly.py`, `reconcile.py`)**: Pure integer EWMA variance detector triggering `anomaly_zscore` when `z > 3` (`delta^2 > 9 * eff_var`), plus integer cross-multiplied reconciliation (`abs(ledger - provider) * 100 > provider`) with deterministic `MockLLMProvider` synthetic export generation.
  - **Monthly Close & Deterministic PDF Statements (`statements.py`)**: Freezes immutable `app.monthly_statements` per `(tenant_id, period)` with canonical sorted-JSON SHA-256 and pure-Python deterministic PDF-1.4 bytes (`pypdf`-verified).
- **Database Schema (`0007_cost_engine_and_budgets.py`)**:
  - Added `FORCE ROW LEVEL SECURITY` tenant tables `app.usage_events`, `app.cost_ledger`, `app.tenant_budgets`, and `app.monthly_statements` (`REVOKE UPDATE, DELETE FROM PUBLIC, aegis_app` on outbox, ledger, and closed statements; `17` `app.*` tables verified by Prover).
  - Added `platform.price_book` (seeded across `mock`, `gemini`, `openai`, `ollama`, `internal`, and `*`), `platform.infra_cost_pools`, `platform.shared_cost_allocations`, trigger-synced `platform.cost_daily_aggregates`, `platform.v_tenant_monthly_costs`, and `platform.cost_alerts` without granting `aegis_platform` any access on `app.*`.
- **Pipeline, Worker, APIs, Seeder & Dashboard**:
  - Wired `RateBudgetGateStage` (Stage 5) & `MeterAuditEmitStage` (Stage 12) for sync + SSE `/v1/chat`, embed metering in `/v1/search`, ingest+embed metering in `/v1/documents` & `rag/ingest.py`, Celery tasks (`aegis.rate_usage_events`, `aegis.check_spend_anomalies`, `aegis.run_monthly_close`, `aegis.reconcile_provider_export`), endpoints `/v1/usage*` & `/v1/platform/costs*` (plus `finance_viewer` API key minting in `/v1/api-keys`), 90-day seeder [`tools/seed/seed_usage.py`](../../../tools/seed/seed_usage.py), and FinOps dashboard [`ops/grafana/dashboards/cost-per-tenant.json`](../../../ops/grafana/dashboards/cost-per-tenant.json).

## Done-When Verification Evidence

All five Phase 06 "Done when" criteria were verified directly against live `pgvector:pg16` + `redis:7-alpine` containers in CI run `48037449798` ([`tests/integration/test_cost_and_budgets.py`](../../../tests/integration/test_cost_and_budgets.py)) and Hypothesis property tests ([`tests/unit/test_cost_engine.py`](../../../tests/unit/test_cost_engine.py)):

1. **Pool + Direct Costs Exact to Micro-Dollar**:
   - Hypothesis property test verified `sum(shares) == pool_micros` and dictionary permutation invariance across random pools up to `$10,000` (`10_000_000_000` micros).
   - Container integration test allocated prime `pool_micros = 1_000_003` across Orbit + Vertex and verified `SUM(shared_cost_allocations) == 1_000_003` and `total_cost_micros == total_direct_micros + total_adjustment_micros + 1_000_003`.
2. **Replay Idempotence & Append-Only Guarantees**:
   - Replaying duplicate `request_id = "p06-chat-1"` returned `None`, re-running `rate_pending_usage_events` inserted `0` new charge rows, and `UPDATE app.usage_events` / `DELETE FROM app.cost_ledger` under `aegis_app` both failed with `ProgrammingError`.
3. **Budget Threshold Alerts, `402` Hard Block & Model Degrade**:
   - After deleting the Redis spend key to confirm Postgres reconciliation self-healing, `POST /v1/chat` at `100%` spend under `exceed_action="block"` returned HTTP `402` (`code="budget_exceeded"`) while committing both `budget.threshold_80` and `budget.exceeded` audit records + `platform.cost_alerts` rows.
   - Switching `exceed_action="degrade"` (`degrade_model_alias="fast"`) downgraded a `model_alias="reasoning"` chat call to `model="mock-fast"` with `budget_degraded=True`.
4. **Deterministic Monthly Close Double-Run Checksums**:
   - Calling `POST /v1/platform/costs/close` twice returned byte-identical `statement_sha256` and `pdf_sha256` payloads, and `GET /v1/usage/statements/{period}/pdf` parsed cleanly via `pypdf.PdfReader`.
5. **`finance_viewer` Isolation (Cost Aggregates vs. `messages`)**:
   - Calling `/v1/platform/costs`, `/v1/platform/costs/alerts`, and `/v1/platform/costs/price-book` with `finance_viewer` returned HTTP `200`; `/v1/conversations/{id}`, `/v1/usage`, and `POST /v1/platform/costs/pools` returned HTTP `403`.
   - Direct SQL query via `aegis_platform` succeeded on `platform.cost_daily_aggregates` and raised `ProgrammingError` on `app.messages`.
6. **Anomaly Detector (`z > 3`), Provider Reconciliation (`> 1%`), 90-Day Seeder & CI Suite**:
   - 24h EWMA baseline + spike triggered `anomaly_zscore` (`z > 3`); synthetic Mock export with `+250 bps` variance triggered `provider_reconciliation`; 90-day seeder re-run inserted `0` duplicate events.
   - **Verify job (`147377750676`)**: `ruff check`, `ruff format --check`, `mypy --strict` (`126` source files), `142 passed` unit tests (`62.69s`), `pii_eval`, `guardrails_bench` (`+17.278 ms`), and `gitleaks` (`31 commits scanned`, `no leaks found`).
   - **Integration & Compose job (`147378898010`)**: `7 passed` Testcontainers integration suites (`119.43s`), `tools.prover.run` `11/11` checks across all `17` `app.*` tables on PostgreSQL `16.16`, and Compose `/v1/readyz` + `/v1/healthz` + RFC-7807 `404`/`401` smoke checks.
   - Artifacts: [`ci-cost-output.txt`](./ci-cost-output.txt), [`ci-verify-highlights.txt`](./ci-verify-highlights.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).

## Scope Notes & Test Boundaries

- Container integration (`Testcontainers`) and Docker Compose smoke verification ran on GitHub Actions `ubuntu-latest` because local Windows Docker Desktop/WSL2 awaits a system reboot.
- All unit and CI billing assertions run against `MockLLMProvider` and seeded `platform.price_book` micro-USD rates; no external cloud provider billing APIs are invoked in CI.
