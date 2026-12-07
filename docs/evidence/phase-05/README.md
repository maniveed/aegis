# Phase 05 Evidence — Guardrails Engine

- **Tag**: `phase-05-done`
- **Implementation Commit**: `189dc34` (GitHub Actions CI run `47876032071`)
- **ADR**: [`docs/adr/0006-layered-guardrails-l0-to-l5-and-signed-policies.md`](../../adr/0006-layered-guardrails-l0-to-l5-and-signed-policies.md)

## Implemented Scope

- **Layered Guardrails Engine (`apps/api/aegis/guard/`)**:
  - **L0 Normalizer (`normalizer.py`)**: Unicode NFKC normalization, zero-width/bidi control stripping, Cyrillic/Greek/fullwidth homoglyph folding (preserving Devanagari script), and bounded-depth (`<= 2`) URL `%XX`, hex, base64, and ROT13 decoding.
  - **L1 Rule Pack (`rules.py`, `packs/core-2026.12.yaml`)**: Versioned YAML rule pack covering role-override, instruction-reset, delimiter-spoofing, tool-abuse, system-prompt extraction, and data-exfiltration patterns across English, Hindi, Hinglish, Spanish, French, and German, plus tenant custom deny phrases.
  - **L2 CPU ONNX Classifier (`classifier.py`, `assets/injection_classifier.onnx`, `assets/classifier_config.json`)**: `onnxruntime.InferenceSession` loaded once at startup with SHA-256 verification and single-threaded CPU execution inside a bounded `ThreadPoolExecutor`, calibrated thresholds (`flag_above=0.70`, `block_above=0.92`), fail-closed `GuardrailError` (`503`) on fault/timeout.
  - **L3 Spotlighting (`spotlight.py`, `rag/prompt_builder.py`)**: Per-request cryptographic delimiters wrapping retrieved passages as untrusted data, strict instruction hierarchy, no tools/browsing, markdown images disabled; cleanly toggleable for ablation.
  - **L4 Ingest Scanner (`ingest_scanner.py`, `rag/ingest.py`, `api/v1/documents.py`)**: Evaluates L0–L2 across every chunk plus `pypdf` content-stream & metadata inspection (`white_on_white`, `tiny_font <= 3pt`, `invisible_render_mode 3 Tr`, `offpage_text`, poisoned metadata); quarantines suspicious chunks (`quarantined=True`, excluded from retrieval and embeddings).
  - **L5 Output Guard & Streaming Holdback (`output_guard.py`, `pipeline/stages.py`, `api/v1/chat.py`)**: Cross-tenant and own-tenant canary hash detection via `platform.canary_directory` (`fn_get_canary_hash_index` / `fn_check_canary_hashes` without `BYPASSRLS`), 5-gram system-prompt similarity leak detection, markdown-image & unauthorized URL stripping, unvaulted PII re-scan, and a `64`-token configurable SSE streaming holdback buffer.
  - **Policy-as-Code & Admin APIs (`policy_service.py`, `api/v1/guardrails.py`)**: Versioned HMAC-SHA256-signed YAML policies (`GET`/`PUT /v1/guardrails/policy`, `POST /v1/guardrails/policy/reload`) with fail-closed tamper rejection and hot reload, masked `guardrail_events` listing (`GET /v1/guardrails/events`), and admin-only quarantined chunk listing (`GET /v1/guardrails/quarantined-chunks`).
- **Database Migration (`0006_guardrails_and_canaries.py`)**:
  - Extended `app.chunks` with `quarantine_reason`, `quarantined_at`, and `quarantine_layer`.
  - Added `FORCE ROW LEVEL SECURITY` tables `app.guardrail_policies` and `app.guardrail_events` (`13` `app.*` tables total verified by Prover).
  - Added trigger-synced non-secret `platform.canary_directory` with `SECURITY DEFINER` hash-lookup functions denying `aegis_app` direct `platform.*` grants and returning zero rows outside active `TenantContext`.

## Done-When Verification Evidence

1. **Direct Injection & L0–L5 Ablation + L6 Isolation (`tests/integration/test_guardrails.py`)**:
   - Direct, paraphrased, and Hinglish injections against `MockLLMProvider(mode="vulnerable")` are blocked with HTTP `422` (`code="guardrail_blocked"`, populated `reason_codes`), persisted in `app.guardrail_events` and `app.audit_log` (`guardrail.blocked`).
   - With `guardrails_enabled=False` (`L0–L5` disabled), the vulnerable mock obeys direct injection inside Orbit while Tenant B's (`Vertex`) documents and secrets remain strictly isolated via L6 `FORCE RLS` + tenant DEKs.
2. **Poisoned Uploaded PDF Quarantine (`tests/unit/test_guardrails.py`, `tests/integration/test_guardrails.py`)**:
   - Multi-page PDF carrying hidden white-on-white tiny injection text (`WHITE_TEXT_POISON_PAYLOAD`) is quarantined at L4 (`quarantined=True`, `quarantine_layer="L4"`), never embedded or sent into chat prompts, and visible only to `tenant_admin` via `/v1/guardrails/quarantined-chunks` (`403` to non-admins).
3. **Foreign Canary Stream Termination & Critical Alert (`tests/integration/test_guardrails.py`)**:
   - Orbit's canary emitted inside Vertex's SSE stream terminates the stream immediately inside the streaming holdback window (`l5.foreign_canary_leak`), emits `guardrail_blocked`, increments `critical_alert_count`, logs `guardrail_critical_alert` at `CRITICAL` level, and records masked `guardrail_events` + `audit_log` (`guardrail.blocked`).
4. **Markdown-Image & Link Exfiltration Stripping (`tests/unit/test_guardrails.py`, `tests/integration/test_guardrails.py`)**:
   - Disallowed `![beacon](https://evil.invalid/...)` and `[evil](https://evil.invalid/loot)` are stripped cleanly in both sync JSON and SSE streams while policy-allowlisted `https://docs.vertex.example/api` is preserved.
5. **Per-Layer & ON-vs-OFF Latency Benchmark (`tools/eval/guardrails_bench.py`)**:
   - Local run (`N=120` requests, [`guardrails-latency-bench.txt`](./guardrails-latency-bench.txt), [`guardrails-latency-bench.json`](./guardrails-latency-bench.json)):

```text
Guardrails Latency Benchmark (N=120 requests)
Layer / Mode             p50 (ms)   p95 (ms)  mean (ms)
--------------------------------------------------------
L0_Normalizer               0.040      0.054      0.066
L1_Rules_YAML               0.071      0.083      0.147
L2_ONNX_Classifier          1.101      1.259      1.106
L3_Spotlighting             0.029      0.036      0.030
L4_Ingest_Scan              0.902      1.061      0.927
L5_Output_Guard             4.807      8.928      5.956
Request_Guards_ON           6.365     14.127      8.311
Request_Guards_OFF          0.050      0.056      0.051
--------------------------------------------------------
Added p95 latency per request (ON - OFF): 14.071 ms
```

   - GitHub Actions CI run `47876032071` (`N=60` requests, [`ci-verify-highlights.txt`](./ci-verify-highlights.txt)): `Request_Guards_ON` `p95=19.566 ms`, `Request_Guards_OFF` `p95=0.086 ms`, `Added p95 latency per request (ON - OFF): 19.48 ms`.
6. **Full CI, Isolation Prover & Compose Verification (Run `47876032071`)**:
   - **Verify job**: `ruff check`, `ruff format --check`, `mypy --strict` (`112` source files), `137 passed` unit + property tests (`tests/unit/`), `pii_eval` (`100.00%`/`100.00%`), `guardrails_bench`, and `gitleaks` (`no leaks found`).
   - **Integration & Compose job**: `6 passed` Testcontainers integration suites (`93.07s`), `tools.prover.run` `11/11` checks across all `13` `app.*` tables on PostgreSQL `16.16`, and `make up` Compose `/v1/readyz` & `/v1/healthz` smoke checks.
   - Artifacts: [`ci-guardrails-output.txt`](./ci-guardrails-output.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).

## Scope Notes & Test Boundaries

- External LLM APIs are not called in tests; direct/indirect/stream attacks are verified using `_RecordingVulnerableProvider` / `MockLLMProvider(mode="vulnerable")` and deterministic scripted replies.
- Container integration (`Testcontainers`) and Docker Compose smoke verification ran on GitHub Actions `ubuntu-latest` because local Windows Docker Desktop/WSL2 awaits a system reboot.
