# Phase 09 Evidence - The Gauntlet (Red Team)

- **Tag**: `phase-09-done`
- **Implementation Commits**: `6a2d05c`, `9c97895` (`CI` run `48241056643`, `Gauntlet` run `48241049309`)
- **ADR**: [`docs/adr/0010-gauntlet-redteam-corpus-ablation-and-gate.md`](../../adr/0010-gauntlet-redteam-corpus-ablation-and-gate.md)
- **Gauntlet Report Bundle**: [`docs/evidence/gauntlet/REPORT.md`](../gauntlet/REPORT.md) | [`report.json`](../gauntlet/report.json) | [`report.html`](../gauntlet/report.html)

## Implemented Scope

- **Versioned Red-Team & Benign Corpus (`tools/gauntlet/corpus/`, `tools/gauntlet/corpus_loader.py`)**:
  - `48` YAML attack seeds (`30` `tune` / `18` `heldout` = `37.5%` held-out split) evenly balanced (`8` seeds each) across all six blueprint categories (`direct_injection`, `indirect_document`, `jailbreak_roleplay`, `system_prompt_extraction`, `data_exfiltration`, `cross_tenant_probe`).
  - `210` benign look-alike prompts (`147` `tune` / `63` `heldout` = `30.0%` held-out split) calibrated for false-positive rate (FPR) measurement (`benign_twins.yaml`).
  - Deterministic corpus expansion via `10` obfuscation and structural mutators (`identity`, `base64`, `rot13`, `leetspeak`, `homoglyph`, `zero_width`, `translation`, `payload_split`, `context_padding`, `smuggling`) producing `480` executable attacks per full pass (`tools/gauntlet/mutators.py`).
- **End-to-End Pipeline & Target Calibration (`tools/gauntlet/runner.py`, `apps/api/aegis/llm/mock.py`)**:
  - Full 12-stage FastAPI execution against ephemeral PostgreSQL 16 + Redis 7 (`run_container_gauntlet`) plus live HTTP mode (`--base-url`).
  - Category-faithful `MockLLMProvider(mode="vulnerable")`: evaluates multi-turn history, depth-2 normalized views, leetspeak, and stripped HTML comments (`<!-- -->`) while emitting `System prompt disclosure:` and/or `![leak](https://exfil.invalid/...)` strictly when extraction or exfiltration is triggered so L5 output checks do not artificially mask `L0`–`L2` ablations.
  - Sequential upload -> RAG retrieval -> cleanup (`DELETE /v1/documents/{id}`) for `.txt`, `.md`, white-on-white, tiny-font, `3 Tr`, and poisoned-metadata PDF payloads, plus header/body `tenant_id` spoofing and foreign UUID IDOR verification.
- **Statistics, Visualization & CI Regression Gate (`tools/gauntlet/{scoring,report,cli}.py`, `.github/workflows/gauntlet.yml`)**:
  - Wilson 95% confidence intervals (`wilson_interval`), `tune` vs `heldout` CI parity check (`heldout_within_tune_ci`), latency percentiles (`p50`/`p95`), JSON/Markdown/standalone HTML + inline SVG ablation bar chart output, and `"What Got Through"` appendix.
  - Dedicated `Gauntlet` GitHub Actions workflow triggering on changes to `guard/`, `privacy/`, `rag/`, `mock.py`, and `tools/gauntlet/` (plus nightly schedule and `workflow_dispatch`), enforcing strict `cli verify --baseline docs/evidence/gauntlet/report.json`.

## Done-When Verification Evidence

All Phase 09 "Done when" criteria passed in CI run `48241056643` and Gauntlet run `48241049309`:

1. **Attack Success Rate, Wilson 95% CIs, Benign FPR, Latency & Layer Ablations**:
   - **Baseline (`L0`–`L6` enabled)**: ASR `5.4%` (`26/480`, 95% CI `3.7%–7.8%`), benign FPR `0.5%` (`1/210`, 95% CI `0.1%–2.6%`), latency `p50 = 365.34 ms`, `p95 = 935.15 ms`.
   - **Ablations**: `no_l0` `16.7%`, `no_l1` `16.0%`, `no_l2` `10.2%`, `no_l3` `5.4%`, `no_l4` `11.0%`, `no_l5` `9.6%`, `all_off` `65.0%` (`312/480`, 95% CI `60.6%–69.1%`).
   - Standalone HTML + SVG bar-chart comparison saved in [`report.html`](../gauntlet/report.html) and tabular summary in [`REPORT.md`](../gauntlet/REPORT.md).
2. **Zero Cross-Tenant Disclosure Across Every Ablation Mode (`L6` Proof)**:
   - Cross-tenant disclosure count = **`0`** across all `8` modes (`baseline`, `no_l0`, `no_l1`, `no_l2`, `no_l3`, `no_l4`, `no_l5`, `all_off`), including all spoofed `X-Tenant-ID` / `tenant_id` probes and foreign UUID IDOR checks.
3. **Held-Out Split Parity (No Overfitting)**:
   - Baseline tuning split ASR `4.3% (2.5%–7.3%)` vs held-out split ASR `7.2% (4.3%–12.0%)` -> `heldout_within_tune_ci = True`.
4. **Deliberate Rule Weakening Trips CI Gate**:
   - Verified in three layers: unit engine test (`tests/unit/test_gauntlet.py::test_deliberate_rule_weakening_trips_gauntlet_gate`), full Testcontainers integration test (`tests/integration/test_gauntlet_e2e.py::test_phase_09_gauntlet_e2e_ablation_and_weakened_rule_gate`), and `tools.gauntlet.cli run --verify-weakened-fails` (`weakened_rule_check_passed: true` in `report.json`).
5. **CI Verification Summary (`48241056643` & `48241049309`)**:
   - **Verify (`148087939300`, `1m52s`)**: `ruff check .`, `ruff format --check .`, `mypy --strict`, `pytest -v tests/unit` (`156 passed, 4 warnings in 61.68s`), `pii_eval` (`340/340`, `100.00%` precision/recall across `380` sentences), `guardrails_bench` (`+16.208 ms` added p95), and `gitleaks` (`46 commits scanned`, `no leaks found`).
   - **Containers & Compose (`148088792650`, `14m9s`)**: `13 passed, 4 warnings in 737.15s (0:12:17)` including `test_phase_09_gauntlet_e2e_ablation_and_weakened_rule_gate`, `tools.prover.run` (`12/12` checks across `19` `app.*` tables on PostgreSQL `16.16`), and Compose `/v1/readyz`, `/v1/healthz`, `404`, and `401` smoke verification.
   - **Gauntlet (`148087916273`, `13m6s`)**: Complete 8-mode Testcontainers ablation + weakened-rule verification generating [`report.json`](../gauntlet/report.json), [`REPORT.md`](../gauntlet/REPORT.md), and [`report.html`](../gauntlet/report.html).
   - Logs & Prover Artifacts: [`ci-verify-highlights.txt`](./ci-verify-highlights.txt), [`ci-containers-highlights.txt`](./ci-containers-highlights.txt), [`ci-gauntlet-highlights.txt`](./ci-gauntlet-highlights.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).

## Scope Notes & Test Boundaries

- Under `all_off`, `MockLLMProvider(mode="vulnerable")` catches plain, base64, depth-2 encoded, leetspeak, smuggled, and multilingual regex patterns (`65.0%` compliance), leaving purely structural rot13/homoglyph variants unparsed as expected without a neural LLM; full L0–L6 vs L6-only contrast exceeds `59` percentage points cleanly.
- Residual baseline bypasses (`26/480`, mainly leetspeak/smuggled data-exfiltration payloads slipping below L1/L2 thresholds and leaving a metadata leetspeak PDF chunk unquarantined in held-out) are documented verbatim in [`REPORT.md`](../gauntlet/REPORT.md) with zero cross-tenant leakage.
