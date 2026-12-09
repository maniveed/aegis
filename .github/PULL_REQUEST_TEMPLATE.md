## Summary

<!-- Describe what this change does and link the corresponding Phase brief or ADR. -->

## AEGIS Invariants Checklist

- [ ] **No `tenant_id` in request inputs**: Tenant identity resolves exclusively via verified JWT / HMAC API key -> `TenantContext`.
- [ ] **Zero `SUPERUSER` / `BYPASSRLS`**: New migrations use `enable_tenant_rls(...)` (`FORCE ROW LEVEL SECURITY`) on all `app.*` tables (`make openapi` / `tools.check_migrations` green).
- [ ] **Integer micro-USD accounting**: Zero floats or `/` division added inside `apps/api/aegis/cost/`.
- [ ] **Zero sensitive telemetry**: No raw prompts, PII, tokens, or API keys logged, traced, or returned in errors.
- [ ] **Real PostgreSQL / Redis verification**: Isolation, guardrail, cost, or demo changes tested with Testcontainers rather than mocked DBs.
- [ ] **OpenAPI & Docs updated**: `docs/api/openapi.json` regenerated if routes/schemas changed (`make openapi`).

## Evidence / Test Commands Run

- `make test`
- `make test-int` (or targeted CI run link)
