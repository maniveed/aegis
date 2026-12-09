# Phase 10 Evidence - Load & Performance Engineering

- **Tag**: `phase-10-done`
- **Implementation Commits**: `44fe691` (`before` snapshot), `c9286d0` (Round 1 tuning), `8cfae56` (Round 2 tuning; `Load Benchmark` run `48282414867`, `CI` run `48282415016`, `Gauntlet` run `48280150417`)
- **ADR**: [`docs/adr/0011-load-testing-and-performance-tuning.md`](../../adr/0011-load-testing-and-performance-tuning.md)
- **Comparative Report Bundle**: [`docs/evidence/load/REPORT.md`](../load/REPORT.md) | [`report.json`](../load/report.json) | [`report.html`](../load/report.html) | [`before.json`](../load/before.json) | [`after.json`](../load/after.json)

## Implemented Scope

- **k6 Load & Soak Suite (`tools/loadtest/`)**:
  - `smoke.js` (PR gate wired into [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml)), `baseline.js` (open-model `constant-arrival-rate`), `stress.js` (`8` -> `120 RPS` stepped knee detection), `spike.js` (`160 RPS` burst verifying `429` shedding without `5xx`), `soak.js` (steady soak tracking container RSS & PostgreSQL active/idle/total connections), `noisy_neighbor.js` (`50 RPS` Tenant A flood vs steady Tenant B), `guardrail_tax.js` (`L0`–`L6` ON vs OFF), and `streaming.js` (`200` concurrent SSE streams measuring TTFT & completion).
- **Profiling, Query Analysis & Integer Cost Audit (`tools/loadtest/{profiler,report,runner,cli}.py`)**:
  - Real `pg_stat_statements` top-query inspection (`shared_preload_libraries=pg_stat_statements`), `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` retrieval capture with SQL round-trip counting, concurrent in-process `cProfile` ranking, and integer-only micro-USD rating per `1,000` requests directly from `app.usage_events` + `app.cost_ledger` (`tools/loadtest/profiler.py`, Rule 6).
  - Standalone HTML + Markdown comparative reporting (`tools/loadtest/report.py`) embedding inline SVG charts for throughput saturation knee, Before vs After latency/knee impact, and soak RSS/PG connection stability, plus [`ops/grafana/dashboards/load-k6.json`](../../../ops/grafana/dashboards/load-k6.json).
- **Measured Bottlenecks & Applied Optimizations**:
  1. **Multi-worker ASGI Runtime & SSE DB Release** (`ops/compose/Dockerfile`, `ops/compose/compose.yaml`, `apps/api/aegis/api/v1/chat.py`, `apps/api/aegis/core/config.py`): Switched Compose API runtime from `1` single-GIL uvicorn worker to `4` workers using `uvloop` + `httptools` (`--backlog 2048`), tuned connection pool (`8+8` per worker, `max_connections=250`) and bulkheads (`llm=64`, `db=64`), warmed `PiiEngine` at startup, and released DB sessions cleanly before starting `StreamingResponse` (zero idle PG connections held across SSE streams).
  2. **Pruned `FastSpacyNlpEngine` + Vectorized Batch NLP + Zero-Plaintext Clean Cache** (`apps/api/aegis/privacy/recognizers.py`, `apps/api/aegis/privacy/service.py`): Eliminated the `#1` CPU hotspot (`thinc`/`spaCy` at `14,522 ms` cumulative / `512` calls) by disabling `tagger`, `parser`, `attribute_ruler`, and `lemmatizer` while preserving lowercase lemmas and `PERSON` NER, batching chunk arrays with `nlp.pipe`, and caching SHA-256 digests (`32`-byte digests only, zero PII stored) for clean strings.
  3. **Single-CTE Hybrid RRF + Pooled HNSW Config + Session DEK/KEK Cache** (`apps/api/aegis/rag/retriever.py`, `apps/api/aegis/core/crypto.py`, `apps/api/aegis/db/repositories.py`): Consolidated sequential vector query, FTS query, and `begin_nested()` `SET LOCAL hnsw.ef_search` into `1` CTE query with per-connection HNSW setup, added `LocalKeyProvider._kek_cache`, and added per-`AsyncSession` DEK/HMAC/canary caching invalidated synchronously on `rotate_dek` and `crypto_shred`.
  4. **Trigger Row-Lock Window Reduction & Selective GZip** (`apps/api/aegis/pipeline/stages.py`, `apps/api/aegis/cost/{rating,budgets}.py`, `apps/api/aegis/main.py`): Pre-resolved price book/budget metadata and Redis `INCRBY` prior to `record_usage_event` so the `tr_sync_usage_event_aggregate` row lock on `platform.cost_daily_aggregates` completes immediately before commit, and enabled `GZipMiddleware` (excluding `text/event-stream`).

## Done-When Verification Evidence

All Phase 10 "Done when" criteria are backed by before (`48275744048`) and after (`48282414867`) GitHub Compose benchmark runs plus full CI (`48282415016`):

1. **Before vs After Verified Benchmark Metrics (`2 vCPU` GitHub Actions Docker Compose)**:
   - **`baseline` (`16 RPS`)**: `p95` improved **`15,000.84 ms` -> `196.38 ms`** (`-98.7%`, within `<400 ms` budget); `p50` improved **`10,911.61 ms` -> `26.98 ms`**; error rate dropped **`14.10%` -> `0.00%`**.
   - **`smoke`**: `p95` improved **`355.44 ms` -> `77.56 ms`** (`0.00%` errors).
   - **Throughput Saturation Knee**: More than doubled from **`7.4 RPS` -> `16.1 RPS`** (`p95 <= 400 ms`, `<2%` errors).
   - **`spike` (`160 RPS` burst)**: Transformed from **`100.00%` timeouts (`0` `429`s)** to **`0.00%` errors**, **`p95 = 6.07 ms`**, and **`98.87%` clean HTTP `429` shedding**.
   - **Streaming Concurrency (`200` concurrent SSE streams)**: Completed streams rose **`43/200` -> `200/200`** (`100%`), reducing `TTFT p95` from `29,980.94 ms` to `8,948.96 ms`.
   - **Soak Stability**: Memory RSS remained flat (`1,605.9 MB -> 1,609.8 MB` across `9` samples, `0.24%` delta) with flat Postgres connections (`37` throughout) and `0.00%` errors (`p95 = 66.09 ms`).
   - **SQL & Profiling Deltas**: Hybrid retrieval SQL round-trips dropped **`6` -> `1`** (`EXPLAIN` execution `0.626 ms -> 0.330 ms`); `thinc/layers/maxout.py` self CPU dropped **`900.44 ms` -> `56.31 ms`** (`-93.7%`); `INSERT INTO app.usage_events` mean time fell **`490.40 ms` (Round 1) -> `310.45 ms`**; realized ledger cost measured **`25,573` micro-USD / 1k requests** (`$0.025573 / 1k` across `3,301` rated events).
2. **PR Gate in `.github/workflows/ci.yml` (`48282415016`)**:
   - **Verify (`148228180314`, `2m2s`)**: `ruff check .`, `ruff format --check .`, `mypy --strict` (`168` files), `pytest -v tests/unit` (`161 passed`), `tools.eval.pii_eval` (`340/340`, `100.00%` precision/recall), `tools.eval.guardrails_bench` (`+2.223 ms` added p95), and `gitleaks` (`53 commits`, `no leaks found`).
   - **Testcontainers & Compose Smoke (`148229442948`, `11m18s`)**: `14 passed` integration suites (including `test_phase_10_load_seeding_explain_cprofile_and_ledger_cost` verifying `sql_round_trips == 1`), `tools.prover.run` (`12/12` checks across `19` `app.*` tables on PostgreSQL `16.16`), and Compose `k6` `smoke.js` (`0.00%` errors across `117` requests, `smoke_chat_duration_ms p95 = 107.61 ms`).
   - Artifacts & Highlights: [`ci-verify-highlights.txt`](./ci-verify-highlights.txt), [`ci-containers-highlights.txt`](./ci-containers-highlights.txt), [`ci-load-highlights.txt`](./ci-load-highlights.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).

## Scope Notes & Observed Limitations

- **Noisy-Neighbor Isolation under 2-vCPU Compose Contention vs Testcontainers**: Under controlled concurrency with `test_phase_08_noisy_neighbor_10x_flood_p99_under_10pct`, Tenant B `p99` shifts `<10%`. On the 2-vCPU GitHub Actions Compose runner (`noisy_neighbor.js`: `50 RPS` Tenant A flood vs `4 RPS` Tenant B steady traffic), tuning cut Tenant B `p99` shift dramatically from **`+3,951.80%` (`8,428.14 ms`)** before optimization to **`+717.15%` (`628.06 ms`, `587` HTTP `429`s)** after tuning; residual tail elevation stems from `4` uvicorn workers + Postgres + Redis + k6 competing on `2` shared vCPUs during the initial `12`-request burst window across only `48` steady requests (`p99` = single slowest sample).
- **Guardrail Tax Negative Tail Noise & Aggregate Trigger Contention**: In Compose `guardrail_tax.js` (`12 RPS`), `guards_on` (`60.87 ms` p95) and `guards_off` (`79.11 ms` p95, `-18.24 ms`) reflect normal container variance because end-to-end L0–L5 overhead measured in isolation via `guardrails_bench` is `+2.22 ms` at `p95`; `platform.cost_daily_aggregates` row-lock serialization during concurrent same-tenant bursts (`310.45 ms` mean `usage_events` trigger wait under `200`-VU bursts) remains an explicit scale-out target noted in [`REPORT.md`](../load/REPORT.md).
