"""End-to-end integration tests with real Postgres and Keycloak (PKCE + service + RBAC)."""

import asyncio
import base64
import hashlib
import html
import re
import secrets
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from uuid import UUID

import httpx
import jwt
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import select, update
from testcontainers.core.container import DockerContainer
from testcontainers.core.wait_strategies import HttpWaitStrategy
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer

from aegis.cli import bootstrap_platform_admin
from aegis.core.config import Settings
from aegis.core.errors import ErrorCode
from aegis.core.rbac import Role
from aegis.core.tenancy import tenant_session_scope
from aegis.db.engine import build_async_engine, build_session_factory
from aegis.db.models import ApiKey, User
from aegis.main import create_app

_REPO_ROOT = Path(__file__).resolve().parents[2]
_REALM_PATH = _REPO_ROOT / "ops" / "keycloak" / "realm.json"


async def _pkce_login(
    *,
    keycloak_base_url: str,
    username: str,
    password: str,
    redirect_uri: str = "http://localhost:3000/callback",
) -> str:
    """Execute a real OIDC Authorization Code + PKCE flow against Keycloak."""
    code_verifier = secrets.token_urlsafe(48)
    challenge_digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(challenge_digest).rstrip(b"=").decode("ascii")

    auth_url = f"{keycloak_base_url}/realms/aegis/protocol/openid-connect/auth"
    token_url = f"{keycloak_base_url}/realms/aegis/protocol/openid-connect/token"

    async with httpx.AsyncClient(follow_redirects=False, timeout=20.0) as client:
        auth_page = await client.get(
            auth_url,
            params={
                "client_id": "aegis-web",
                "response_type": "code",
                "scope": "openid",
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            },
        )
        assert auth_page.status_code == 200, (
            auth_page.status_code,
            auth_page.headers.get("location"),
            auth_page.text,
        )

        action_match = re.search(r'action="([^"]+)"', auth_page.text)
        assert action_match is not None, "Expected login form action URL from Keycloak"
        action_url = html.unescape(action_match.group(1))

        # Python's http.cookiejar skips Secure cookies over http://localhost; set them
        # on the client jar directly for the local test container.
        for raw_cookie in auth_page.headers.get_list("set-cookie"):
            parsed_cookie = SimpleCookie()
            parsed_cookie.load(raw_cookie)
            for name, morsel in parsed_cookie.items():
                if morsel.value:
                    client.cookies.set(name, morsel.value)

        login_resp = await client.post(
            action_url,
            data={"username": username, "password": password},
        )
        assert login_resp.status_code == 302, (
            f"Login failed for {username}: status={login_resp.status_code} body={login_resp.text}"
        )
        location = login_resp.headers["location"]
        query = parse_qs(urlparse(location).query)
        code = query["code"][0]

        token_resp = await client.post(
            token_url,
            data={
                "grant_type": "authorization_code",
                "client_id": "aegis-web",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
        )
        assert token_resp.status_code == 200, token_resp.text
        return str(token_resp.json()["access_token"])


async def _client_credentials_login(
    *,
    keycloak_base_url: str,
    client_id: str,
    client_secret: str,
) -> str:
    """Obtain an OIDC service access token using client_credentials grant."""
    token_url = f"{keycloak_base_url}/realms/aegis/protocol/openid-connect/token"
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        assert resp.status_code == 200, resp.text
        return str(resp.json()["access_token"])


@pytest.mark.integration
async def test_keycloak_sso_pkce_jit_rbac_api_keys_and_tenant_provisioning() -> None:
    """Verify full Phase 01 auth, RBAC enforcement, API keys, and tenant provisioning."""
    keycloak_box = (
        DockerContainer("quay.io/keycloak/keycloak:26.0")
        .with_exposed_ports(8080)
        .with_env("KEYCLOAK_ADMIN", "admin")
        .with_env("KEYCLOAK_ADMIN_PASSWORD", "admin")
        .with_env("KC_HTTP_ENABLED", "true")
        .with_env("KC_HOSTNAME_STRICT", "false")
        .with_volume_mapping(str(_REALM_PATH), "/opt/keycloak/data/import/realm.json", "ro")
        .with_command("start-dev --import-realm")
        .waiting_for(
            HttpWaitStrategy(8080, "/realms/aegis/.well-known/openid-configuration")
            .for_status_code(200)
            .with_startup_timeout(120)
        )
    )

    with (
        PostgresContainer("pgvector/pgvector:pg16", driver="asyncpg") as pg,
        RedisContainer("redis:7-alpine") as redis_box,
        keycloak_box as kc,
    ):
        database_url = pg.get_connection_url()
        redis_url = f"redis://{redis_box.get_container_host_ip()}:{redis_box.get_exposed_port(redis_box.port)}/0"
        kc_host = kc.get_container_host_ip()
        kc_port = kc.get_exposed_port(8080)
        keycloak_base = f"http://{kc_host}:{kc_port}"

        alembic_cfg = Config("alembic.ini")
        alembic_cfg.set_main_option("sqlalchemy.url", database_url)
        await asyncio.to_thread(command.upgrade, alembic_cfg, "head")

        settings = Settings(
            env="ci",
            database_url=database_url,
            redis_url=redis_url,
            oidc_issuer=f"{keycloak_base}/realms/aegis",
            oidc_jwks_url=f"{keycloak_base}/realms/aegis/protocol/openid-connect/certs",
            oidc_audience="aegis-api",
        )

        # Bootstrap initial platform tenant + platform_admin via CLI helper.
        boot_engine = build_async_engine(settings)
        boot_sessions = build_session_factory(boot_engine)
        try:
            async with boot_sessions() as boot_session:
                _, _, bootstrap_key = await bootstrap_platform_admin(
                    session=boot_session,
                    settings=settings,
                    idp_subject="bootstrap-cli-admin",
                    email="platform-admin@aegis.example",
                    issue_api_key=True,
                    seed_demo_tenants=False,
                )
        finally:
            await boot_engine.dispose()
        assert bootstrap_key is not None

        app = create_app(settings)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as api,
        ):
            # 1. Platform admin logs in via Keycloak PKCE and provisions Orbit + Vertex + Acme.
            platform_admin_jwt = await _pkce_login(
                keycloak_base_url=keycloak_base,
                username="platform-admin",
                password="aegis-dev-pass",
            )
            unverified_hdr = jwt.get_unverified_header(platform_admin_jwt)
            unverified_claims = jwt.decode(
                platform_admin_jwt,
                options={"verify_signature": False},
            )
            created_tenant_ids: dict[str, UUID] = {}
            for slug, name in (
                ("orbit", "Orbit Health"),
                ("vertex", "Vertex Bank"),
                ("acme", "Acme Robotics"),
            ):
                created = await api.post(
                    "/v1/platform/tenants",
                    headers={"Authorization": f"Bearer {platform_admin_jwt}"},
                    json={"slug": slug, "name": name, "plan": "enterprise"},
                )
                assert created.status_code == 201, (
                    f"{created.text} | hdr={unverified_hdr} | "
                    f"iss={unverified_claims.get('iss')} "
                    f"aud={unverified_claims.get('aud')} "
                    f"tid={unverified_claims.get('tid')} "
                    f"roles={unverified_claims.get('roles')} "
                    f"keys={sorted(unverified_claims.keys())}"
                )
                assert created.json()["slug"] == slug
                created_tenant_ids[slug] = UUID(created.json()["id"])

            dup = await api.post(
                "/v1/platform/tenants",
                headers={"Authorization": f"Bearer {platform_admin_jwt}"},
                json={"slug": "acme", "name": "Acme Duplicate"},
            )
            assert dup.status_code == 409

            # Bootstrap CLI API key also lists provisioned tenants.
            boot_list = await api.get(
                "/v1/platform/tenants",
                headers={"X-API-Key": bootstrap_key},
            )
            assert boot_list.status_code == 200
            assert {t["slug"] for t in boot_list.json()} >= {"platform", "orbit", "vertex", "acme"}

            # 2. Keycloak PKCE logins across roles + JIT provisioning + matrix checks.
            orbit_member_jwt = await _pkce_login(
                keycloak_base_url=keycloak_base,
                username="orbit-member",
                password="aegis-dev-pass",
            )
            orbit_analyst_jwt = await _pkce_login(
                keycloak_base_url=keycloak_base,
                username="orbit-analyst",
                password="aegis-dev-pass",
            )
            orbit_auditor_jwt = await _pkce_login(
                keycloak_base_url=keycloak_base,
                username="orbit-auditor",
                password="aegis-dev-pass",
            )
            orbit_admin_jwt = await _pkce_login(
                keycloak_base_url=keycloak_base,
                username="orbit-admin",
                password="aegis-dev-pass",
            )
            vertex_admin_jwt = await _pkce_login(
                keycloak_base_url=keycloak_base,
                username="vertex-admin",
                password="aegis-dev-pass",
            )
            platform_finance_jwt = await _pkce_login(
                keycloak_base_url=keycloak_base,
                username="platform-finance",
                password="aegis-dev-pass",
            )
            orbit_service_jwt = await _client_credentials_login(
                keycloak_base_url=keycloak_base,
                client_id="aegis-service-orbit",
                client_secret="orbit-dev-service-client",
            )

            me_member = await api.get(
                "/v1/me",
                headers={"Authorization": f"Bearer {orbit_member_jwt}"},
            )
            assert me_member.status_code == 200
            assert me_member.json()["tenant_slug"] == "orbit"
            assert me_member.json()["role"] == Role.MEMBER.value
            assert me_member.json()["permissions"] == ["chat:use", "doc:read"]

            me_service = await api.get(
                "/v1/me",
                headers={"Authorization": f"Bearer {orbit_service_jwt}"},
            )
            svc_claims = jwt.decode(orbit_service_jwt, options={"verify_signature": False})
            assert me_service.status_code == 200, (
                f"{me_service.text} | tid={svc_claims.get('tid')} roles={svc_claims.get('roles')}"
            )
            assert me_service.json()["tenant_slug"] == "orbit"
            assert me_service.json()["role"] == Role.SERVICE.value

            me_analyst = await api.get(
                "/v1/me",
                headers={"Authorization": f"Bearer {orbit_analyst_jwt}"},
            )
            assert me_analyst.status_code == 200
            assert me_analyst.json()["role"] == Role.ANALYST.value

            me_auditor = await api.get(
                "/v1/me",
                headers={"Authorization": f"Bearer {orbit_auditor_jwt}"},
            )
            assert me_auditor.status_code == 200
            assert me_auditor.json()["role"] == Role.SECURITY_AUDITOR.value

            # Non-platform roles are denied on /v1/platform/tenants.
            for token in (
                orbit_member_jwt,
                orbit_analyst_jwt,
                orbit_auditor_jwt,
                orbit_admin_jwt,
                platform_finance_jwt,
                orbit_service_jwt,
            ):
                denied = await api.post(
                    "/v1/platform/tenants",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"slug": "unauthorized-tenant", "name": "Nope"},
                )
                assert denied.status_code == 403
                assert denied.json()["code"] == ErrorCode.FORBIDDEN

            # Roles without apikey:manage are denied on /v1/api-keys.
            for token in (
                orbit_member_jwt,
                orbit_analyst_jwt,
                orbit_auditor_jwt,
                platform_finance_jwt,
                orbit_service_jwt,
            ):
                denied = await api.get(
                    "/v1/api-keys",
                    headers={"Authorization": f"Bearer {token}"},
                )
                assert denied.status_code == 403

            # 3. API key lifecycle, cross-tenant 404, and revocation (abuse test #7).
            key_create = await api.post(
                "/v1/api-keys",
                headers={"Authorization": f"Bearer {orbit_admin_jwt}"},
                json={"name": "orbit-ci-runner", "role": "service", "scopes": ["chat:use"]},
            )
            assert key_create.status_code == 201, key_create.text
            created_key = key_create.json()
            plaintext_key = created_key["plaintext_key"]
            key_id = created_key["id"]

            # Key works and narrows scopes strictly to chat:use.
            key_me = await api.get("/v1/me", headers={"Authorization": f"Bearer {plaintext_key}"})
            assert key_me.status_code == 200
            assert key_me.json()["tenant_slug"] == "orbit"
            assert key_me.json()["auth_method"] == "api_key"
            assert key_me.json()["permissions"] == ["chat:use"]

            # Vertex admin listing keys cannot see Orbit keys, and DELETE returns uniform 404.
            vertex_list = await api.get(
                "/v1/api-keys",
                headers={"Authorization": f"Bearer {vertex_admin_jwt}"},
            )
            assert vertex_list.status_code == 200
            assert vertex_list.json() == []

            cross_delete = await api.delete(
                f"/v1/api-keys/{key_id}",
                headers={"Authorization": f"Bearer {vertex_admin_jwt}"},
            )
            assert cross_delete.status_code == 404

            # Orbit admin revokes the key; immediate reuse fails with 401.
            revoked = await api.delete(
                f"/v1/api-keys/{key_id}",
                headers={"Authorization": f"Bearer {orbit_admin_jwt}"},
            )
            assert revoked.status_code == 204

            reused_revoked = await api.get(
                "/v1/me",
                headers={"Authorization": f"Bearer {plaintext_key}"},
            )
            assert reused_revoked.status_code == 401

            # Expired API key fails with 401.
            expired_create = await api.post(
                "/v1/api-keys",
                headers={"Authorization": f"Bearer {orbit_admin_jwt}"},
                json={"name": "orbit-expired", "role": "service", "scopes": ["chat:use"]},
            )
            assert expired_create.status_code == 201
            exp_key_id = expired_create.json()["id"]
            exp_plaintext = expired_create.json()["plaintext_key"]

            session_factory = app.state.aegis.session_factory
            orbit_tenant_id = created_tenant_ids["orbit"]
            async with tenant_session_scope(session_factory, tenant_id=orbit_tenant_id) as db:
                await db.execute(
                    update(ApiKey)
                    .where(ApiKey.id == exp_key_id)
                    .values(expires_at=datetime.now(UTC) - timedelta(minutes=5))
                )

            expired_key_resp = await api.get(
                "/v1/me",
                headers={"X-API-Key": exp_plaintext},
            )
            assert expired_key_resp.status_code == 401

            # 4. Suspended user with valid unexpired JWT is rejected with 403 (abuse test #8).
            member_subject = me_member.json()["subject"]
            async with tenant_session_scope(session_factory, tenant_id=orbit_tenant_id) as db:
                await db.execute(
                    update(User)
                    .where(User.idp_subject == member_subject)
                    .values(status="suspended")
                )

                stored_user = (
                    await db.execute(select(User).where(User.idp_subject == member_subject))
                ).scalar_one()
                assert stored_user.status == "suspended"

            suspended_resp = await api.get(
                "/v1/me",
                headers={"Authorization": f"Bearer {orbit_member_jwt}"},
            )
            assert suspended_resp.status_code == 403
            assert suspended_resp.json()["code"] == ErrorCode.FORBIDDEN
