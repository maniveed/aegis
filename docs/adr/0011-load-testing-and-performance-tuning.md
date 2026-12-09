# ADR-0011: Load Testing Architecture, Profiling & Hot-Path Performance Tuning

- **Status**: Accepted
- **Date**: 2026-12-09
- **Phase**: 10 — Load & Performance

## Context

AEGIS executes a 12-stage authenticated, RLS-enforced, PII-masked, and guardrail-checked pipeline on every `/v1/chat` and `/v1/search` call. Before shipping production containers and Terraform definitions in Phase 11, we need reproducible load tests quantifying throughput, latency percentiles (`p50`/`p95`/`p99`), saturation behavior ("the knee"), memory/connection stability under sustained soak, noisy-neighbor tail-latency isolation, guardrail CPU tax, 200-way SSE holdback behavior, and exact cost per 1,000 requests—paired with measured before/after optimizations backed by PostgreSQL query plans and Python CPU profiling.

## Decision

1. **Standardized k6 Scenario Suite (`tools/loadtest/`)**:
   - Implement all eight Section 5.5 k6 scenarios (`smoke.js`, `baseline.js`, `stress.js`, `spike.js`, `soak.js`, `noisy_neighbor.js`, `guardrail_tax.js`, `streaming.js`) with thresholds codified directly inside each script and configurable arrival rates/durations via `K6_*` environment variables so CI runs fast smoke/benchmark passes cleanly while full long-duration sweeps remain runnable locally with identical scripts.
   - Wire `k6` `smoke.js` (`grafana/k6:0.55.0`) into `.github/workflows/ci.yml` on every PR and push against the booted Docker Compose stack.

2. **Reproducible Profiler, Query-Plan Inspector & Cost Accounting (`tools/loadtest/`)**:
   - Capture PostgreSQL `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` plans and `pg_stat_statements` statistics on hybrid retrieval SQL alongside Python hot-path `cProfile` profiles and live OS/DB telemetry (RSS memory, `pg_stat_activity` active/idle connections, OpenMetrics `/metrics`).
   - Query `app.cost_ledger` directly after load runs to compute exact integer micro-USD cost per 1,000 requests.

3. **Targeted Hot-Path Optimizations (Measured Before vs After)**:
   - First benchmark the Phase 09 runtime baseline (`BEFORE`) untouched to identify and prove actual bottlenecks.
   - Apply measured fixes targeting: (a) consolidating sequential retrieval SQL + eliminating per-query nested savepoints in `hybrid_retrieve_with_usage`, (b) short-TTL / request-scoped DEK & KEK caching invalidated cleanly on rotation/shredding, (c) multi-worker `uvicorn` with `uvloop`/`httptools` and tuned pool sizing, and (d) selective non-SSE gzip response compression.
   - Re-run identical scenarios (`AFTER`) on matched runner hardware and publish complete before/after tables, `EXPLAIN (ANALYZE, BUFFERS)` findings, and SVG charts in `docs/evidence/load/REPORT.md`.

## Consequences

- Every PR continuously guards basic latency/error regression via k6 `smoke.js` in `ci.yml`.
- All published latency, knee, memory stability, noisy-neighbor shift, and cost-per-1k claims in `docs/evidence/load/REPORT.md` map directly to captured machine artifacts in `docs/evidence/load/` and `docs/evidence/phase-10/`.
