# Phase 01 Evidence — Identity, SSO & RBAC

## Verified on Local & GitHub Actions (`ubuntu-latest`)

1. **Keycloak PKCE Sign-In, Service Client, JIT Provisioning & Tenant Provisioning**:
   - Verified end-to-end in GitHub Actions run [`47534234528`](https://github.com/maniveed/aegis/actions/runs/47534234528) (`tests/integration/test_keycloak_sso.py` + `tests/integration/test_readyz_containers.py`: `2 passed in 72.12s`).
   - Exercises real `quay.io/keycloak/keycloak:26.0` with [ops/keycloak/realm.json](../../../ops/keycloak/realm.json), Authorization Code + PKCE (`S256`) for human roles, `client_credentials` for `service`, `POST /v1/platform/tenants`, `GET /v1/me`, `GET/POST/DELETE /v1/api-keys`, `bootstrap_platform_admin`, revoked/expired API keys, cross-tenant `404` on foreign key IDs, and `403` cutoff for suspended users with valid unexpired JWTs.
   - Sequence diagram: [login-sequence.md](./login-sequence.md)
   - CI & container logs: [ci-integration.txt](./ci-integration.txt)

2. **7-Role Permission Matrix & Route Policy Lint**:
   - All 91 `(role, permission)` cells (grants and denials across `member`, `analyst`, `tenant_admin`, `security_auditor`, `finance_viewer`, `platform_admin`, and `service`), API-key scope intersection, OpenAPI `tenant_id` prohibition, and FastAPI `/v1` route decorator introspection pass in CI (`105 passed`).
   - Output artifact: [permission-matrix.txt](./permission-matrix.txt)

3. **Auth Abuse Suite (No Detail Leakage)**:
   - Cryptographic rejections (`expired`, `wrong_aud`, `wrong_iss`, `alg=none`, `HS256` public-key confusion, `unknown kid`, `immature nbf`, `missing tid`, `unknown role`) return uniform RFC 9457 `401` / `403` `application/problem+json` responses without leaking internal causes (`tests/unit/test_auth_abuse.py`), while `revoked key`, `expired key`, and `suspended user` are verified against real PostgreSQL (`tests/integration/test_keycloak_sso.py`).

4. **ADR-0002**:
   - Recorded 7-role RBAC and auth design in [0002-rbac-roles-and-auth-model.md](../../adr/0002-rbac-roles-and-auth-model.md).
