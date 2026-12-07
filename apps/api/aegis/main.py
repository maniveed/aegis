"""FastAPI application factory and lifespan lifecycle hooks."""

import inspect
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from redis.asyncio import Redis

from aegis.api.v1.router import v1_router
from aegis.core.config import Settings, get_settings
from aegis.core.crypto import KeyProvider, build_key_provider
from aegis.core.errors import register_exception_handlers
from aegis.core.jwks import JwkCache
from aegis.core.logging import configure_logging
from aegis.core.middleware import RequestIdMiddleware
from aegis.core.state import AppState, DependencyProbe
from aegis.db.engine import (
    assert_non_privileged_role,
    build_platform_engine,
    build_runtime_engine,
    build_session_factory,
    check_postgres_ready,
)
from aegis.guard.service import GuardrailEngine, build_guardrail_engine
from aegis.llm.router import LLMRouter, build_llm_router
from aegis.privacy.service import PiiEngine

logger = logging.getLogger("aegis.app")


async def _check_redis(redis_client: Redis) -> None:
    pong = redis_client.ping()
    if inspect.isawaitable(pong):
        await pong


def create_app(
    settings: Settings | None = None,
    *,
    postgres_probe: DependencyProbe | None = None,
    redis_probe: DependencyProbe | None = None,
    jwk_cache: JwkCache | None = None,
    key_provider: KeyProvider | None = None,
    llm_router: LLMRouter | None = None,
    pii_engine: PiiEngine | None = None,
    guardrail_engine: GuardrailEngine | None = None,
) -> FastAPI:
    """Build and configure the FastAPI application instance via factory pattern."""
    resolved_settings = settings or get_settings()
    configure_logging(
        level=resolved_settings.log_level,
        service_name=resolved_settings.service_name,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db_engine = build_runtime_engine(resolved_settings)
        platform_engine = build_platform_engine(resolved_settings)
        session_factory = build_session_factory(db_engine)
        platform_session_factory = build_session_factory(platform_engine)
        resolved_key_provider = key_provider or build_key_provider(resolved_settings)
        resolved_router = llm_router or build_llm_router(resolved_settings)
        resolved_pii_engine = pii_engine or PiiEngine(
            spacy_model=resolved_settings.pii_spacy_model,
            timeout_seconds=resolved_settings.pii_detector_timeout_seconds,
        )
        resolved_guardrail_engine = guardrail_engine or build_guardrail_engine(
            resolved_settings,
            pii_engine=resolved_pii_engine,
        )

        if resolved_settings.verify_db_role_on_startup and postgres_probe is None:
            await assert_non_privileged_role(db_engine)
            await assert_non_privileged_role(platform_engine)

        redis_client: Redis = Redis.from_url(
            resolved_settings.redis_url,
            decode_responses=True,
        )
        resolved_jwk_cache = jwk_cache or JwkCache(
            jwks_url=resolved_settings.oidc_jwks_url,
            cache_ttl_seconds=resolved_settings.jwks_cache_ttl_seconds,
            force_refresh_cooldown_seconds=resolved_settings.jwks_force_refresh_cooldown_seconds,
            http_timeout_seconds=resolved_settings.oidc_http_timeout_seconds,
        )

        async def _default_pg_probe() -> None:
            await check_postgres_ready(db_engine)

        async def _default_redis_probe() -> None:
            await _check_redis(redis_client)

        app.state.aegis = AppState(
            settings=resolved_settings,
            db_engine=db_engine,
            session_factory=session_factory,
            platform_engine=platform_engine,
            platform_session_factory=platform_session_factory,
            key_provider=resolved_key_provider,
            llm_router=resolved_router,
            pii_engine=resolved_pii_engine,
            guardrail_engine=resolved_guardrail_engine,
            redis=redis_client,
            jwk_cache=resolved_jwk_cache,
            postgres_probe=postgres_probe or _default_pg_probe,
            redis_probe=redis_probe or _default_redis_probe,
        )
        logger.info("api_startup_complete")
        try:
            yield
        finally:
            logger.info("api_shutdown_started")
            if guardrail_engine is None:
                resolved_guardrail_engine.close()
            await redis_client.aclose()
            await platform_engine.dispose()
            await db_engine.dispose()
            logger.info("api_shutdown_complete")

    app = FastAPI(
        title="AEGIS AI Gateway",
        version=resolved_settings.service_version,
        openapi_url="/v1/openapi.json",
        docs_url="/v1/docs",
        redoc_url=None,
        max_body_size=resolved_settings.max_body_size_bytes,
        lifespan=lifespan,
    )
    register_exception_handlers(app)
    app.add_middleware(RequestIdMiddleware)
    app.include_router(v1_router)
    return app
