# ADR-0007: Integer Micro-USD Cost Ledger, Outbox Metering, Largest-Remainder Allocation, and Deterministic Monthly Close

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** 06 — Metering & Cost Engine

## Context

Phase 06 requires AEGIS to meter chat, embedding, and ingestion workloads to the exact micro-dollar (`1 USD = 1_000_000` micro-USD), prevent double-billing under retries or event reordering, enforce hot-path tenant budgets via Redis reconciled against Postgres, allocate shared infrastructure cost pools fairly across tenants, detect hourly spend anomalies, reconcile against provider exports, and produce reproducible monthly close statements with `finance_viewer` cost visibility strictly isolated from tenant message bodies.

## Decisions

1. **Integer-Only Micro-USD Arithmetic (`AGENTS.md` Rule 6)**
   - Every monetary amount (`in_micros_per_1m`, `out_micros_per_1m`, `cached_micros_per_1m`, `amount_micros`, `pool_micros`, `monthly_limit_micros`, statement totals) is represented as signed or non-negative Python `int` and PostgreSQL `BIGINT`.
   - Zero `float` values or floating-point divisions appear anywhere inside `apps/api/aegis/cost/`.
   - Token rating uses exact ceiling division:
     `cost_micros = (numerator + 999_999) // 1_000_000` when `numerator > 0`, else `0`.
   - Shared infrastructure cost pools use exact integer largest-remainder allocation (`allocate_pool_largest_remainder`), breaking remainders deterministically by `(-remainder, str(tenant_id))` so `sum(shares) == pool_micros` holds identically across any input ordering.
   - Hourly spend anomaly detection (`EWMA` + `z > 3` variance test) and provider export reconciliation (`abs(ledger - provider) * 100 > provider`) both run via exact integer cross-multiplication and `math.isqrt`.

2. **Transactional Outbox (`app.usage_events`) & Append-Only Ledger (`app.cost_ledger`)**
   - `app.usage_events` and `app.cost_ledger` live in `app` schema with `FORCE ROW LEVEL SECURITY` and composite foreign keys to `app.conversations` / `app.documents` / `app.usage_events`.
   - `aegis_app` holds strictly `INSERT` and `SELECT` privileges (`REVOKE UPDATE, DELETE ... FROM PUBLIC, aegis_app`).
   - Outbox idempotence uses `UNIQUE (tenant_id, request_id)` with `ON CONFLICT DO NOTHING`.
   - Rating idempotence uses a partial unique index `uq_cost_ledger_charge_event` on `(tenant_id, usage_event_id) WHERE usage_event_id IS NOT NULL AND entry_kind = 'charge'`, ensuring replaying or reordering usage events never mutates totals.
   - Corrections never mutate existing rows; they append new `entry_kind = 'adjustment'` rows referencing `adjusts_ledger_id`.

3. **Schema-Isolated Platform Cost Views (`platform.*`) and `finance_viewer` Separation**
   - `aegis_platform` keeps zero privileges on schema `app` (enforced by migration `0003` and CI Prover).
   - Non-PII numeric aggregates (`requests_count`, `tokens_*`, `cpu_ms`, `stored_bytes`, `direct_cost_micros`, `adjustment_micros`, `shared_cost_micros`) flow via `SECURITY DEFINER` `AFTER INSERT` triggers from `app.usage_events` and `app.cost_ledger` into `platform.cost_daily_aggregates` and read-only view `platform.v_tenant_monthly_costs`.
   - `aegis_app` retains zero direct table privileges on `platform.*`, resolving active effective-dated rates via `SECURITY DEFINER` function `platform.fn_lookup_price_book(...)`.
   - `finance_viewer` authenticates under `@requires(Permission.COST_READ)` to `/v1/platform/costs*` (which executes on `aegis_platform` via `platform.*`) while receiving HTTP `403` on tenant endpoints and PostgreSQL `permission denied for schema app` at the database role boundary.

4. **Hot-Path Redis Budgets & Safe 402 / Degrade Enforcement**
   - `Stage 5` (`RateBudgetGateStage`) reads Redis key `aegis:budget:spend:{tenant_id}:{YYYY-MM}`, reconciles against authoritative ledger + pending rated events on miss or stale discrepancy, emits an `80%` threshold audit/alert once per billing period, and at `100%` either persists a committed `budget.exceeded` alert before raising HTTP `402 BUDGET_EXCEEDED` (`block`) or rewrites `ctx.model_alias` to `degrade_model_alias` (`degrade`).

5. **Deterministic Monthly Close & Zero-Dependency PDF Generation**
   - Monthly close freezes canonical line items (`direct_cost_micros`, `shared_cost_micros`, `adjustments_micros`, feature breakdown, request/token totals) inside `app.monthly_statements` (`REVOKE UPDATE, DELETE FROM aegis_app`).
   - Re-running close for the same `(tenant_id, period)` recomputes the canonical snapshot from immutable ledger entries and deterministic PDF-1.4 bytes anchored to period boundaries (no wall-clock timestamps inside hashed payloads), yielding identical `statement_sha256` and `pdf_sha256` checksums on every execution.

## Consequences

- Finance reconciliation, replay tolerance, budget gating, and cross-tenant isolation hold without relaxing RLS, introducing `BYPASSRLS`, or touching floating-point arithmetic.
- Adding a new LLM provider or pricing tier requires only inserting a new effective-dated `platform.price_book` row; historical ledger rows stay untouched.
