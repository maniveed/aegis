# ADR-0006: Layered Guardrails (L0–L5) and Signed Tenant Guardrail Policies

- **Status**: Accepted
- **Date**: 2026-12-07
- **Phase**: Phase 05 — Guardrails engine

## Context

Phase 05 requires individually toggleable, measurable defense layers (L0–L5) against direct prompt injection, indirect document/PDF injection, system-prompt extraction, markdown/URL exfiltration, and cross-tenant or same-tenant canary disclosure across synchronous, asynchronous ingestion, and 64-token SSE streaming execution paths, while keeping L6 (PostgreSQL `FORCE RLS` + per-tenant DEKs) invariant even when all guardrail layers (L0–L5) are turned off.

## Decisions

1. **Defense-in-Depth Layered Engine (`apps/api/aegis/guard/`)**:
   - **L0 Normalizer (`normalizer.py`)**: Unicode NFKC normalization, zero-width/bidi control stripping, Cyrillic/Greek/fullwidth homoglyph folding, and bounded-depth (depth <= 2) decoding of URL (`%XX`), hex, base64, and ROT13 payloads.
   - **L1 Versioned YAML Rule Pack (`rules.py`, `packs/core-2026.12.yaml`)**: Explainable pattern families (`role_override`, `instruction_reset`, `delimiter_spoofing`, `tool_abuse`, `system_prompt_extraction`, `data_exfiltration`) covering English, Hindi (Devanagari), Hinglish, Spanish, French, and German variants plus tenant custom deny lists.
   - **L2 CPU ONNX Classifier (`classifier.py`, `assets/injection_classifier.onnx`)**: `onnxruntime.InferenceSession` loaded once at startup with `CPUExecutionProvider`, executed inside a bounded `ThreadPoolExecutor` with configurable worker count, timeout (fail-closed if unavailable when enabled), and calibrated thresholds (`flag_above=0.70`, `block_above=0.92`). Supports custom external ONNX model overrides via `Settings`.
   - **L3 Spotlighting (`spotlight.py` + `rag/prompt_builder.py`)**: Wraps retrieved passages inside per-request cryptographic random delimiters (`<<<UNTRUSTED_CONTEXT_{nonce}>>>`), attaches explicit instruction hierarchy, disables tool/browsing claims, and instructs no markdown images; toggleable cleanly for L0–L5 ablation.
   - **L4 Ingest Scanner (`ingest_scanner.py`)**: Evaluates L0–L2 over every chunk in both multipart worker ingestion and JSON document creation, plus `pypdf` content-stream & metadata inspection flagging white-on-white fill colors, tiny fonts (`<= 3.0pt`), invisible text rendering mode (`3 Tr`), off-page glyphs, and injected PDF metadata. Suspicious chunks are quarantined (`quarantined=True`) and excluded from retrieval while visible to admins (`Permission.GUARDRAIL_EDIT`).
   - **L5 Output Guard & 64-Token Streaming Holdback (`output_guard.py`)**: Checks both sync completions (Stage 10) and SSE streams (default `64`-token holdback window) for:
     - **Canary leakage**: SHA-256 hash matching against `platform.canary_directory` via `SECURITY DEFINER` function `fn_get_canary_hash_index()` / `fn_check_canary_hashes()` (zero `BYPASSRLS`, zero foreign `tenant_id` disclosure, returns 0 rows without `TenantContext`). Foreign canary triggers immediate termination, `guardrail.blocked` event/audit, and critical alert.
     - **System-prompt n-gram similarity**: Blocks responses echoing system instructions above threshold.
     - **Markdown image & URL allow-list sanitization**: Strips disallowed `![...](...)` image beacons and blocks/strips non-allow-listed exfiltration URLs.
     - **Secret & unvaulted PII re-scan**: Reuses Stage 11/Output PII & secret re-scan (`pii_engine.redact_unvaulted_output`) cleanly.

2. **Signed YAML Policy-as-Code (`app.guardrail_policies`) & Events (`app.guardrail_events`)**:
   - Per-tenant YAML policies (`version`, per-layer `enabled` flags, thresholds, URL allow-list, custom deny list, `holdback_tokens`) are signed with HMAC-SHA256 (`policy_service.py`), versioned cleanly in `app.guardrail_policies`, hot-reloaded without restart via TTL/version cache invalidation, and reject unsigned/tampered policies fail-closed.
   - Guardrail verdicts persist content-free metadata, layer, reason codes, score, and **strictly masked excerpts** (no raw prompt text, secrets, or PII) in `app.guardrail_events`, returning structured `reason_codes` to callers on HTTP `422` (`code="guardrail_blocked"`) or SSE `guardrail_blocked` events.

3. **Layer Switches & Latency Benchmarking**:
   - Every layer (L0–L5) is independently switchable via policy YAML and request/ablation configuration, accompanied by a guard latency benchmark (`tools/eval/guardrails_bench.py`) recording `p50`/`p95` added latency per layer.

## Consequences

- `app.guardrail_policies` and `app.guardrail_events` bring total `FORCE RLS`-enforced `app.*` tables to `13`, verified by `tools/prover/`.
- Disabling L0–L5 allows the deliberately vulnerable `MockLLMProvider` to obey direct/indirect prompt injections against the active caller's tenant context while PostgreSQL RLS + per-tenant DEKs (L6) still prevent cross-tenant data disclosure.
