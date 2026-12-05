# Phase 01 Evidence — OIDC PKCE & API Key Authentication Flow

```mermaid
sequenceDiagram
    autonumber
    actor User as Client / Browser
    participant IdP as Keycloak (dev/CI) / Cognito (AWS)
    participant API as AEGIS FastAPI (/v1)
    participant JWKS as JwkCache (in-memory)
    participant DB as PostgreSQL (platform.tenants / app.users)

    Note over User,IdP: OIDC Authorization Code + PKCE (S256)
    User->>IdP: GET /authorize (client_id=aegis-web, code_challenge)
    IdP-->>User: 302 redirect (?code=...)
    User->>API: POST /token at IdP (code + code_verifier) -> RS256 JWT (tid, roles, aud)
    User->>API: GET /v1/me (Authorization: Bearer <JWT>)

    Note over API,JWKS: Stage 2: Cryptographic Validation (Zero DB hit on rejection)
    API->>API: Check Route Policy (@requires / @authenticated / @public)
    API->>API: Parse unverified header -> enforce alg in {RS256, ES256}, non-empty kid
    API->>JWKS: get_signing_key(kid)
    alt Unknown kid & outside cooldown
        JWKS->>IdP: GET /protocol/openid-connect/certs
        IdP-->>JWKS: Updated JWKS keys
    end
    API->>API: jwt.decode(iss, aud, exp, nbf, leeway=30s)

    Note over API,DB: Stage 3 & 4: Tenant Mapping, JIT Provisioning & RBAC
    API->>DB: SELECT platform.tenants WHERE slug = tid (must be active)
    API->>DB: SELECT app.users WHERE (tenant_id, idp_subject)
    alt First login
        API->>DB: INSERT INTO app.users ... ON CONFLICT DO NOTHING
    end
    API->>DB: Reject 403 if user.status != 'active' (suspended cut off immediately)
    API->>API: Enforce @requires permission against DB user role
    API-->>User: 200 JSON (or uniform 401/403 RFC 9457 problem+json)
```
