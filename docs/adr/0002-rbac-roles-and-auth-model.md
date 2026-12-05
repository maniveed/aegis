# ADR-0002: 7-Role RBAC Matrix, OIDC Token Validation, and API Key Model

- **Status**: Accepted
- **Date**: 2026-12-05
- **Phase**: Phase 01 — Identity, SSO & RBAC

## Context

Phase 01 introduces OIDC authentication (Keycloak locally, Amazon Cognito in AWS), service API keys, just-in-time user provisioning, and route-level authorization. Two design points require explicit specification before implementation:

1. The blueprint notes "7 roles" in Sections 1.2, 3.2, and Appendix C, while the permission table in Section 3.2 displays 6 columns (`member`, `analyst`, `tenant_admin`, `security_auditor`, `finance_viewer`, `platform_admin`) alongside a Keycloak service client and API keys for automated services / load testing.
2. Under Phase 02 (`FORCE ROW LEVEL SECURITY` with `aegis_app`), authentication must validate tokens and map `tid` / API keys before tenant context is finalized without leaking existence or using `BYPASSRLS`.

## Decisions

1. **Seven Explicit Roles (`Role` StrEnum)**:
   - Include the six human roles from Section 3.2 (`member`, `analyst`, `tenant_admin`, `security_auditor`, `finance_viewer`, `platform_admin`) plus a seventh `service` role for OIDC client-credentials service accounts and automated API-key workloads.
   - `service` holds `chat:use` and `doc:read` only (same operational ceiling as `member`, never `pii:reveal`, never admin permissions, and never `platform:*` aggregates).
   - Permission checks are driven from a single declarative mapping (`ROLE_PERMISSIONS`) consumed by route dependencies (`@requires(...)`) and an exhaustive unit test asserting every grant and denial cell, plus route introspection confirming every `/v1` endpoint declares either a permission or `@public_route`.

2. **OIDC JWT Validation & JWKS Refresh**:
   - Accept only asymmetric signatures in the configured allow-list (`RS256`, `ES256`), rejecting `none`, `HS256`, and unpinned algorithms.
   - Enforce `iss`, `aud`, `exp`, `nbf`, and `kid` lookup with a 30-second clock-skew tolerance (`leeway=30`).
   - Cache JWKS keys in memory via `httpx.AsyncClient`; on an unknown `kid`, trigger a single-flight forced JWKS refresh bounded by a short cooldown so key rotation works seamlessly without enabling refresh-flood DoS.

3. **Tenant Claim (`tid`) & JIT User Provisioning**:
   - `tid` is required in verified OIDC tokens and maps to an active row in `platform.tenants` (either by tenant `slug` or UUID). Suspended or unknown tenants are rejected (`403` / `401`).
   - Authenticated humans/clients are JIT-provisioned into `app.users` keyed by `(tenant_id, idp_subject)`. Existing users have their `status` and `role` checked against `app.users` on every request so suspended users are rejected immediately even with a valid unexpired JWT.
   - On first login, the initial role comes from the verified `roles` claim (mapped against known `Role` values); subsequent requests enforce the database `users.role` and `users.status`.

4. **API Keys (`ae_live_<prefix>_<secret>`)**:
   - Plaintext API keys are generated with CSPRNG entropy (`secrets.token_urlsafe`) and returned once upon creation (`POST /v1/api-keys`).
   - Storage records only the visible prefix (`ae_live_xxxxxxxx`), `HMAC-SHA256(server_pepper, full_key)` digest, allowed `scopes`, `expires_at`, and `revoked_at`.
   - Verification uses constant-time `hmac.compare_digest` and intersects key `scopes` with the owning role's permissions.

5. **Schema Staging Across Phase 01 -> Phase 02**:
   - Phase 01 creates `platform.tenants`, `app.users`, and `app.api_keys` (UUID PKs, indexes, unique `(tenant_id, idp_subject)`).
   - Phase 02 overlays `aegis_migrator`/`aegis_app`/`aegis_platform` DB roles, `ENABLE` + `FORCE ROW LEVEL SECURITY`, composite foreign keys, and narrow `SECURITY DEFINER` auth-lookup helpers.

## Consequences

- Every future endpoint is born protected: forgetting `@requires(...)` or `@public_route` fails unit tests in CI immediately.
- Both Keycloak (dev/CI) and Cognito (AWS) share identical verification code; only issuer, JWKS URL, and audience settings differ.
- `finance_viewer` and `platform_admin` cannot invoke `chat:use` or `pii:reveal`, keeping platform billing/operations separate from tenant data access.
