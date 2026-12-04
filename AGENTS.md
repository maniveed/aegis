# AGENTS.md - AEGIS build rules (read at the start of every session)

1. Work on ONE phase at a time. The phase brief in the blueprint is the spec. Do not start the next phase.
2. Plan first: output a short plan (files to touch, tests to write) and wait for approval before coding.
3. Tests first or alongside. A phase is not done until every "Done when" item is demonstrated by a command.
4. NEVER accept a tenant identifier from request input. Tenant comes only from the verified token via TenantContext.
5. NEVER use a superuser or BYPASSRLS role at runtime. Never disable or weaken RLS, auth, or a guardrail to make a test pass.
6. Money is integer micro-USD. No floats in cost code. Ledger rows are append-only; corrections are adjustments.
7. No prompt text, PII, tokens, or secrets in logs, spans, metrics, or error messages.
8. Isolation tests use a REAL Postgres (Testcontainers). Do not mock the database for security tests.
9. Do not invent library APIs. If unsure of a signature or version, read the installed package source or docs and say so. Pin versions in the lockfile; note any you could not verify.
10. Every new route declares a permission; every new tenant table gets FORCE RLS via the helper; CI enforces both.
11. Keep modules small and typed (mypy --strict). Public functions get docstrings explaining WHY.
12. When blocked or when the blueprint is ambiguous, stop and ask. Record decisions as ADRs in docs/adr/.
13. Finish each phase with: updated docs, evidence artifacts in docs/evidence/, a summary of what changed, and a list of anything skipped or uncertain. Do not claim success you have not demonstrated.
