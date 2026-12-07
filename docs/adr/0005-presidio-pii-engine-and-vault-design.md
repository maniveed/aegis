# ADR-0005: Presidio PII Engine, Reversible Vault Tokenization, and Audit Trail

- **Status**: Accepted
- **Date**: 2026-12-07
- **Phase**: Phase 04 — Sensitive-data protection

## Context

Phase 04 requires an in-process, fail-closed sensitive-data protection layer (Pipeline Stages 7 and 11) guaranteeing that zero PII, credentials, or secrets reach any remote or local LLM completion, stream, or embedding provider, while supporting reversible detokenization only for identities holding `pii:reveal`.

## Decisions

1. **Curated In-Process Presidio Registry (`presidio-analyzer==2.2.366`, `en-core-web-sm==3.8.0`)**:
   - Explicitly registers `EmailRecognizer`, `PhoneRecognizer` (`US`, `IN`, `GB`, `DE`, `AU`), `CreditCardRecognizer`, `IbanRecognizer`, and `SpacyRecognizer` (`PERSON` entities over `SpacyNlpEngine`) alongside custom recognizers for Aadhaar (Verhoeff checksum), PAN, IFSC, UPI ID, Indian mobile numbers, MRN, API keys, JWTs (prefix + Shannon entropy), and per-tenant deny-lists.
   - Excludes Presidio's default `UrlRecognizer` so the PII engine never invokes `tldextract` public-suffix network fetches at runtime and remains 100% air-gapped.
   - Resolves overlapping detections via a deterministic priority order (`JWT_TOKEN > API_KEY > IN_AADHAAR > IN_PAN > IN_IFSC > UPI_ID > CREDIT_CARD > IBAN_CODE > MEDICAL_RECORD_NUMBER > EMAIL_ADDRESS > IN_PHONE > PHONE_NUMBER > TENANT_SECRET > PERSON`), breaking ties by higher score and longer span.

2. **Normalizer & Hidden-Channel Coverage**:
   - Pre-scans Unicode NFKC-normalized text after stripping zero-width/bidi controls and decodes bounded obfuscations (`base64`, `%XX` URL-encoding, `hex`, and spaced-out digits) across prompts, filenames, and document titles/metadata.
   - Encoded segments containing recognized PII are masked directly at the container span so neither plaintext nor trivially encoded PII reaches downstream embeddings or LLMs.

3. **Encrypted `app.pii_vault` with Scope-Bound Tokens & Optional Surrogates**:
   - Stores reversible mappings (`tenant_id`, `scope_type`, `scope_id`, `token`, `kind`, `value_hash`, `value_enc`, `expires_at`) in `app.pii_vault` under AES-256-GCM + row AAD and `FORCE ROW LEVEL SECURITY` + composite FK to `app.conversations` (or document scope during ingest).
   - Default tokens use deterministic conversation-stable placeholders (`<EMAIL_1>`, `<AADHAAR_1>`, etc.), with an optional HMAC-keyed format-preserving surrogate generator (`format_preserving=True`).
   - Same normalized PII value within a conversation/document reuses the same placeholder token via keyed SHA-256 `value_hash` lookup, preserving reasoning coherence without storing plaintext hashes.
   - A Celery task (`aegis.purge_expired_pii_vault`) removes expired `pii_vault` rows after their configurable TTL.

4. **Fail-Closed Refusal & Audited Reveals (`app.audit_log`)**:
   - If Presidio initialization, analysis, timeout, or vault persistence fails, Stage 7 refuses the request (`AegisError` HTTP `503`/`422`) and never forwards unmasked text to embeddings or LLMs.
   - Stage 11 restores tokens only when the caller holds `Permission.PII_REVEAL`; every reveal and blocked PII event appends an immutable row to the per-tenant hash-chained `app.audit_log` table (`INSERT`-only privilege for `aegis_app`) without logging sensitive values.

## Consequences

- `app.pii_vault` and `app.audit_log` bring total `FORCE RLS`-protected `app.*` tables to `11`, verified continuously by `tools/prover/`.
- Every document uploaded (`POST /v1/documents` JSON and multipart/Celery worker) and every chat query/retrieved passage is masked prior to `LLMRouter.embed`, `complete`, or `stream`, verified by `RecordingProvider` + a 5,000+ example Hypothesis property test and a 300+ sentence multi-format evaluation suite.
