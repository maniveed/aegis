# Phase 04 Evidence — Sensitive-Data Protection

- **Tag**: `phase-04-done`
- **Implementation Commit**: `0616eaf` (GitHub Actions CI run `47793094269`)
- **ADR**: [`docs/adr/0005-presidio-pii-engine-and-vault-design.md`](../../adr/0005-presidio-pii-engine-and-vault-design.md)

## Implemented Scope

- **Air-Gapped PII Engine (`apps/api/aegis/privacy/`)**:
  - `checksums.py`, `normalizer.py`, `recognizers.py`, `surrogates.py`, `service.py`, `__init__.py`.
  - Offline Presidio analyzer registry excluding `UrlRecognizer` (zero PSL network calls from `tldextract`).
  - Custom Indian and enterprise recognizers: `IN_AADHAAR` (Verhoeff checksum), `IN_PAN`, `IN_IFSC`, `UPI_ID`, `IN_PHONE`, `MEDICAL_RECORD_NUMBER`, `API_KEY`, `JWT_TOKEN`, `ContextualPersonRecognizer`, `TENANT_SECRET`.
  - Delimiter-aligned offset view and hidden-channel normalization (NFKC, zero-width stripping, URL/base64/hex/spaced-digits decode depth 2).
  - Format-preserving surrogates, fail-closed `PiiDetectorError` (`503` refusal without forwarding the prompt), and output unvaulted PII re-scan.
- **Database & Audit Log (`apps/api/aegis/db/`)**:
  - Migration `0005_pii_vault_and_audit_log.py` and ORM models in `models.py`: `PiiVault` (`app.pii_vault`, `FORCE RLS`, composite `(tenant_id, conversation_id)` and `(tenant_id, document_id)` FKs) and `AuditLog` (`app.audit_log`, hash-chained `seq`, `FORCE RLS`, `REVOKE UPDATE, DELETE ON app.audit_log FROM aegis_app`).
  - `repositories.py`: `MessageRepository.list_messages_for_caller`, `PiiVaultRepository`, `AuditLogRepository`, and updated `TenantKeyRepository.crypto_shred` (purging `PiiVault` rows).
- **Pipeline, API & Worker Wiring**:
  - Stage 7 (`PiiTokenizeStage`) and Stage 11 (`DetokenizeStage`) in `apps/api/aegis/pipeline/` (`contracts.py`, `stages.py`, `runner.py`).
  - Wired into `rag/ingest.py`, `api/v1/documents.py`, `search.py`, `conversations.py`, and `chat.py` (SSE token reveal holdback buffer and auto-title masking).
  - Without `pii:reveal`, callers receive tokens (`<EMAIL_1>`, etc.); with `pii:reveal`, callers receive real values and `pii.reveal` is recorded in `app.audit_log`.
  - Celery scheduled task `aegis.purge_expired_pii_vault` in `apps/worker/` (`tasks.py`, `celery_app.py`).
  - Settings (`pii_vault_ttl_seconds`, `pii_detector_timeout_seconds`, `pii_format_preserving_default`, `pii_spacy_model`) and `AppState.pii_engine` injection in `core/config.py`, `core/state.py`, `main.py`.

## Done-When Verification Evidence

1. **Zero-Leak Property Test & Fail-Closed Detector (`tests/unit/test_pii_zero_leak_property.py`, `tests/unit/test_pii_engine.py`)**:
   - Hypothesis property test ran `5000` passing (`0` failing) generated inputs across plain, spaced, zero-width, URL/base64/hex encodings and filenames against `RecordingProvider`, asserting zero leaks to provider wire payloads, structured logs, or OpenTelemetry spans.
   - See [`provider-payload-capture.txt`](./provider-payload-capture.txt) for captured ingress vs `RecordingProvider.embed` / `complete` bytes and content-free entity count logs.
   - Detector errors/timeouts raise `PiiDetectorError` -> HTTP `503`, never forwarding the prompt.
2. **RBAC Detokenization & Audit Trail (`tests/integration/test_pii_protection.py`)**:
   - Real PostgreSQL + Redis + Keycloak container tests verify `pii:reveal` gating, `pii.reveal` entries in `app.audit_log`, crypto-shredding purge of `app.pii_vault`, and PostgreSQL `FORCE RLS` across `11` `app.*` tables.
3. **Evaluation Benchmark (`tools/eval/pii_eval.py`, `tests/eval/pii_eval_set.jsonl`)**:
   - `380` labelled sentences (`340` entities across 12 tags + `40` hard negatives):

```text
PII Evaluation (380 labelled sentences)
Entity            TP    FP    FN  Precision     Recall       F1
----------------------------------------------------------------
AADHAAR           30     0     0   100.00%   100.00% 100.00%
API_KEY           25     0     0   100.00%   100.00% 100.00%
CARD              25     0     0   100.00%   100.00% 100.00%
EMAIL             35     0     0   100.00%   100.00% 100.00%
IBAN              25     0     0   100.00%   100.00% 100.00%
IFSC              25     0     0   100.00%   100.00% 100.00%
JWT               20     0     0   100.00%   100.00% 100.00%
MRN               30     0     0   100.00%   100.00% 100.00%
PAN               30     0     0   100.00%   100.00% 100.00%
PERSON            25     0     0   100.00%   100.00% 100.00%
PHONE             40     0     0   100.00%   100.00% 100.00%
UPI               30     0     0   100.00%   100.00% 100.00%
----------------------------------------------------------------
MICRO_TOTAL      340     0     0   100.00%   100.00% 100.00%
```

4. **CI, Isolation Prover & Compose Verification (Run `47793094269`)**:
   - **Verify job**: `ruff`, `mypy --strict` (`97` source files), `129 passed` unit tests, `pii_eval`, and `gitleaks` (`no leaks found`).
   - **Integration & Compose job**: `5 passed` container integration suites (`81.26s`), `tools.prover.run` `11/11` checks across `11` `app.*` tables on PostgreSQL `16.16`, and `make up` smoke checks (`/v1/readyz` ready, `/v1/healthz` ok, `404`/`401` JSON problem details).
   - Artifacts: [`ci-pii-protection-output.txt`](./ci-pii-protection-output.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).

## Scope Notes & Test Boundaries

- External LLM APIs are not called; provider wire verification uses `RecordingProvider` and `MockLLMProvider`.
- Container integration (`Testcontainers`) and Docker Compose verification ran on GitHub Actions `ubuntu-latest` because local Windows Docker Desktop/WSL2 awaits a system reboot.
- `.gitleaks.toml` allowlists strictly `^tests/eval/pii_eval_set\.jsonl$` for synthetic benchmark tokens.
