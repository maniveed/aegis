# AEGIS Phase 10 - Load & Performance Engineering Report

- **Generated (UTC)**: `2026-12-09T10:40:19.317969+00:00`
- **Hardware**: `Linux x86_64 (2 vCPU)`
- **Active Runtime Config**: `4 uvicorn workers (uvloop+httptools), FastSpacy batch+cache, CTE RRF, DEK/KEK+budget pre-incr, bulkhead=64, gzip`
- **Measured Optimisation Impact (Baseline p95)**: `15000.84 ms` -> **`196.38 ms`** (`+98.7%` change; Knee `7` -> `16 RPS`)

## 1. Scenario Summary (After Tuning)

| Scenario | Requests | Achieved RPS | p50 (ms) | p95 (ms) | p99 (ms) | Error % | 429 % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `smoke` | 117 | 9.6 | 27.68 | 77.56 | 314.03 | 0.00% | 0.00% |
| `baseline` | 321 | 16.0 | 26.98 | 196.38 | 690.38 | 0.00% | 0.00% |
| `spike` | 1324 | 66.2 | 2.70 | 6.07 | 41.06 | 0.00% | 98.87% |
| `soak` | 271 | 6.0 | 33.09 | 66.09 | 88.31 | 0.00% | 0.00% |

## 2. Throughput Ramp & Saturation Knee

- **Measured Knee**: `16.1 RPS` (highest step within `p95 <= 400 ms` & `< 2%` errors)

| Target RPS | Achieved RPS | p50 (ms) | p95 (ms) | p99 (ms) | 200 OK | 429 RL | Errors |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 8 | 8.1 | 28.48 | 50.95 | 67.05 | 81 | 0 | 0 |
| 16 | 16.1 | 28.38 | 168.21 | 229.36 | 161 | 0 | 0 |
| 28 | 28.0 | 34.36 | 6070.40 | 7839.76 | 279 | 0 | 1 |
| 44 | 37.9 | 3650.35 | 6474.23 | 7632.65 | 379 | 0 | 0 |
| 64 | 44.4 | 6436.51 | 10000.68 | 10001.49 | 406 | 0 | 38 |
| 90 | 37.3 | 9999.92 | 10001.16 | 10002.06 | 145 | 0 | 228 |
| 120 | 33.2 | 10000.22 | 10001.45 | 10002.29 | 66 | 0 | 266 |

## 3. Before vs After Bottleneck Optimization

| Metric | Before (`1 worker`, split SQL + savepoint) | After (tuned stack) | Delta |
| --- | --- | --- | --- |
| Baseline p50 (ms) | 10911.61 | **26.98** | -10884.63 ms |
| Baseline p95 (ms) | 15000.84 | **196.38** | -14804.46 ms |
| Baseline p99 (ms) | 15001.24 | **690.38** | -14310.86 ms |
| Saturation Knee (RPS) | 7.4 | **16.1** | +8.7 RPS |
| Retrieval SQL round-trips / query | 6 | **1** | -5 |
| 200 SSE Streams TTFT p95 (ms) | 29980.94 | **8948.96** | -21031.98 ms |

## 4. Isolation, Guardrail Tax, Soak & Ledger Cost

- **Noisy-Neighbor 10x Flood**: Tenant B `p99` moved from `76.86 ms` to `628.06 ms` (`+717.15%`; Tenant A throttled with `587` HTTP `429` responses)
- **Guardrail Latency Tax (L0-L6 ON vs OFF)**: `60.87 ms` vs `79.11 ms` (`-18.24 ms` at `p95`)
- **Streaming Concurrency (`200` SSE streams)**: `200` completed cleanly; `TTFT p50 = 4467.75 ms`, `TTFT p95 = 8948.96 ms`
- **Soak Stability**: RSS `1605.9 MB -> 1609.8 MB` (9 samples), peak Postgres connections `37`
- **Real Ledger Cost per 1,000 Requests**: `3301` rated chat events totaling `84414` micro-USD (`$0.084414`) -> **`25573` micro-USD / 1k requests** (`$0.025573 / 1k`)

## 5. Profiling & EXPLAIN (ANALYZE, BUFFERS)

- **Hybrid Retrieval Plan**: `exec = 0.330 ms`, `planning = 0.446 ms`, `shared_hit = 100`, `shared_read = 0`, `sql_round_trips = 1`

### Top CPU Hotspots (`cProfile`)

| Function | Calls | Self (ms) | Cumulative (ms) | % Total |
| --- | --- | --- | --- | --- |
| `thinc/layers/maxout.py:45(forward)` | 425 | 56.31 | 144.48 | 2.5% |
| `~:0(<method 'send' of '_socket.socket' objects>)` | 1312 | 51.71 | 61.53 | 2.3% |
| `~:0(<method 'switch' of 'greenlet.greenlet' objects>)` | 2262 | 39.22 | 11.30 | 1.7% |
| `~:0(<method 'sendmsg' of '_socket.socket' objects>)` | 942 | 29.03 | 40.24 | 1.3% |
| `~:0(<method 'sub' of 're.Pattern' objects>)` | 62625 | 28.70 | 30.68 | 1.3% |
| `opentelemetry/sdk/trace/__init__.py:1254(start_span)` | 2162 | 26.42 | 106.34 | 1.2% |
| `~:0(<built-in method builtins.isinstance>)` | 190738 | 25.95 | 35.92 | 1.1% |
| `~:0(<method 'recv' of '_socket.socket' objects>)` | 2308 | 23.82 | 32.60 | 1.1% |

## 6. What We Would Do Next

- Offload spaCy NER / Presidio tokenization or move to ONNX INT8 NER to trim per-worker CPU time further.
- Add an external connection multiplexer (PgBouncer transaction pooling) when scaling horizontally past 10 ECS tasks.
