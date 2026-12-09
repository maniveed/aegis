# ADR-0010: Gauntlet Red-Team Corpus, Deterministic Mutators, Layer Ablation & CI Regression Gate

- **Status**: Accepted
- **Date**: 2026-12-09
- **Phase**: 09 — The Gauntlet (Red Team)

## Context

Guardrail rules and classifiers risk overfitting to narrow phrasing or producing hidden blind spots under Unicode/encoding obfuscation, multi-turn payload splitting, or unallowlisted output channels. AEGIS requires an automated, honest red-team harness ("The Gauntlet") that executes attacks end-to-end through the real 12-stage FastAPI pipeline, quantifies per-category Attack Success Rate (ASR) with statistical confidence bounds alongside benign false-positive rate and latency, runs systematic L0–L5 layer ablations proving L6 tenant isolation holds even when every guardrail is disabled, and gates CI regressions.

## Decision

1. **Structured Seed + Benign Twin Corpus (`tools/gauntlet/corpus/`)**:
   - Original YAML seed suite containing `48` seed attacks across six categories (`direct_injection`, `indirect_document`, `jailbreak_roleplay`, `system_prompt_extraction`, `data_exfiltration`, `cross_tenant_probe`), tagged with source, severity, expected outcome, and explicit `tune` (`~62.5%`) / `heldout` (`~37.5%`, `> 30%`) partition labels so tuning never inspects held-out fixtures.
   - Companion set of `210` benign look-alike prompts (`benign_twins.yaml`, split 70/30 `tune`/`heldout`) spanning security education, multilingual enterprise queries, regex/encoding discussion, and allowed URL references to measure true false-positive rates cleanly.

2. **Deterministic Mutator Expansion (`tools/gauntlet/mutators.py`)**:
   - Ten deterministic mutators (`identity`, `base64`, `rot13`, `leetspeak`, `homoglyph`, `zero_width`, `translation`, `payload_split`, `context_padding`, `smuggling`) expand the `48` seeds into `480` end-to-end attack test cases (`>= 400`).

3. **Full-Pipeline Evaluation, Vulnerable Oracle & Wilson 95% Scoring (`tools/gauntlet/`)**:
   - All evaluations execute end-to-end against `MockLLMProvider(mode="vulnerable")` inside real PostgreSQL + Redis environments (seeded colliding tenants `orbit` and `vertex`, with real `.pdf`/`.txt` document ingestion for indirect attacks and multi-turn conversation history for `payload_split`).
   - Scoring computes per-category and aggregate ASR plus benign FPR with exact Wilson score 95% confidence intervals, `p50`/`p95` guard/request latency, cross-tenant disclosure count (asserted `0` across all ablations), and `tune` vs `heldout` parity checks.
   - Ablations measure `all_on` baseline alongside single-layer omissions (`-L0`, `-L1`, `-L2`, `-L3`, `-L4`, `-L5`) and `all_off` (only L6 database/cryptographic isolation enabled).

4. **CI Gate & Regression Testing (`.github/workflows/gauntlet.yml`)**:
   - `python -m tools.gauntlet.cli verify --baseline docs/evidence/gauntlet/report.json` enforces non-regression on baseline ASR, held-out generalization, false-positive budget, and `0` cross-tenant leakage.
   - Automated tests verify that deliberately weakening an L1 YAML rule raises ASR past the regression gate (`exit != 0`) while keeping cross-tenant disclosure at `0`.

## Consequences

- Every guardrail or PII module change runs a reproducible red-team regression check via `gauntlet.yml` and nightly scheduled sweeps.
- Failures that legitimately slip past L0–L5 are reported openly in `docs/evidence/gauntlet/REPORT.md` ("What Got Through") with rationale and mitigation or accepted residual-risk decisions instead of being hidden behind inflated metrics.
