"""FastAPI application factory and lifespan lifecycle hooks."""

import asyncio
import inspect
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import RedirectResponse
from fastapi.routing import APIRoute
from redis.asyncio import Redis
from starlette.middleware.gzip import GZipMiddleware

from aegis.api.v1.router import v1_router
from aegis.audit.worm import build_worm_store
from aegis.core.config import Settings, get_settings
from aegis.core.crypto import KeyProvider, build_key_provider
from aegis.core.errors import register_exception_handlers
from aegis.core.events import TenantEventBus
from aegis.core.jwks import JwkCache
from aegis.core.logging import configure_logging
from aegis.core.metrics import MetricsRegistry
from aegis.core.middleware import RequestIdMiddleware
from aegis.core.rate_limit import RateLimiter
from aegis.core.rbac import get_auth_policy, public_route
from aegis.core.security import SecurityHardeningMiddleware
from aegis.core.state import AppState, DependencyProbe
from aegis.core.telemetry import setup_telemetry
from aegis.db.engine import (
    assert_non_privileged_role,
    build_platform_engine,
    build_runtime_engine,
    build_session_factory,
    check_postgres_ready,
)
from aegis.guard.service import GuardrailEngine, build_guardrail_engine
from aegis.llm.fair_queue import BulkheadPool, WeightedFairScheduler
from aegis.llm.router import LLMRouter, build_llm_router
from aegis.privacy.service import PiiEngine

logger = logging.getLogger("aegis.app")


def _iter_route_policies(app: FastAPI) -> list[tuple[set[str] | None, str, object]]:
    found: list[tuple[set[str] | None, str, object]] = []
    for route in app.routes:
        if isinstance(route, APIRoute):
            found.append((route.methods, route.path, route.endpoint))
        elif hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                if isinstance(ctx.path, str):
                    found.append((ctx.methods, ctx.path, ctx.endpoint))
    return found


def _configure_openapi(app: FastAPI) -> None:
    """Clear inherited router security from explicitly @public_route endpoints in OpenAPI."""

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema is not None:
            return app.openapi_schema
        schema: dict[str, Any] = get_openapi(
            title=app.title,
            version=app.version,
            openapi_version=app.openapi_version,
            description=app.description,
            routes=app.routes,
        )
        paths = schema.get("paths", {})
        if isinstance(paths, dict):
            for methods, route_path, endpoint in _iter_route_policies(app):
                policy = get_auth_policy(endpoint)
                if policy is None or policy.mode != "public":
                    continue
                path_item = paths.get(route_path)
                if not isinstance(path_item, dict):
                    continue
                for method in methods or ():
                    op = path_item.get(method.lower())
                    if isinstance(op, dict):
                        op.pop("security", None)
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]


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
    capture_telemetry_in_memory: bool = False,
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
            if pii_engine is None:
                await asyncio.to_thread(resolved_pii_engine.warm_up)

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

        metrics = MetricsRegistry(
            max_tenant_cardinality=resolved_settings.telemetry_max_tenant_label_cardinality,
        )
        resolved_router.attach_metrics(metrics)
        event_bus = TenantEventBus(redis=redis_client)
        rate_limiter = RateLimiter(
            redis=redis_client,
            enabled=resolved_settings.rate_limit_enabled,
            burst_multiplier=resolved_settings.rate_limit_burst_multiplier,
            local_fallback_factor=resolved_settings.rate_limit_local_fallback_factor,
            metrics=metrics,
        )
        wfq_scheduler = WeightedFairScheduler(
            max_concurrency=resolved_settings.llm_bulkhead_max_concurrency,
            max_queue_size=resolved_settings.wfq_max_queue_size,
            default_wait_timeout_seconds=resolved_settings.wfq_wait_timeout_seconds,
            metrics=metrics,
        )
        llm_bulkhead = BulkheadPool(
            name="llm",
            max_concurrency=resolved_settings.llm_bulkhead_max_concurrency,
            wait_timeout_seconds=resolved_settings.wfq_wait_timeout_seconds,
        )
        ingest_bulkhead = BulkheadPool(
            name="ingest",
            max_concurrency=resolved_settings.ingest_bulkhead_max_concurrency,
            wait_timeout_seconds=resolved_settings.wfq_wait_timeout_seconds,
        )
        db_bulkhead = BulkheadPool(
            name="db",
            max_concurrency=resolved_settings.db_bulkhead_max_concurrency,
            wait_timeout_seconds=resolved_settings.request_timeout_seconds,
        )
        worm_store = build_worm_store(resolved_settings)
        telemetry_handle = setup_telemetry(
            service_name=resolved_settings.otel_service_name or resolved_settings.service_name,
            service_version=resolved_settings.service_version,
            environment=resolved_settings.env,
            exporter_endpoint=(
                resolved_settings.otel_exporter_endpoint
                if resolved_settings.telemetry_enabled
                else None
            ),
            capture_in_memory=capture_telemetry_in_memory,
            fastapi_app=app,
            db_engine=db_engine,
            instrument_libraries=resolved_settings.telemetry_enabled,
        )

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
            metrics=metrics,
            telemetry=telemetry_handle,
            event_bus=event_bus,
            rate_limiter=rate_limiter,
            wfq_scheduler=wfq_scheduler,
            llm_bulkhead=llm_bulkhead,
            ingest_bulkhead=ingest_bulkhead,
            db_bulkhead=db_bulkhead,
            worm_store=worm_store,
        )
        logger.info("api_startup_complete")
        try:
            yield
        finally:
            logger.info("api_shutdown_started")
            telemetry_handle.shutdown()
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
    if resolved_settings.gzip_enabled:
        app.add_middleware(
            GZipMiddleware,
            minimum_size=resolved_settings.gzip_minimum_size,
        )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(resolved_settings.cors_allowed_origins),
        allow_credentials=bool(resolved_settings.cors_allowed_origins),
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "X-API-Key",
            "X-Request-ID",
            "Idempotency-Key",
            "Content-Type",
        ],
    )
    app.add_middleware(
        SecurityHardeningMiddleware,
        max_body_size_bytes=resolved_settings.max_body_size_bytes,
        max_upload_bytes=resolved_settings.max_upload_bytes,
        max_json_depth=resolved_settings.max_json_depth,
        request_timeout_seconds=resolved_settings.request_timeout_seconds,
        csp_policy=resolved_settings.csp_policy,
        enable_hsts=resolved_settings.env in {"dev", "demo", "prod"},
    )
    app.add_middleware(RequestIdMiddleware)

    @app.get("/", include_in_schema=False)
    @public_route
    async def root_redirect() -> RedirectResponse:
        """Redirect root requests directly to the interactive Swagger UI."""
        return RedirectResponse(url="/v1/docs", status_code=307)

    @app.get("/metrics", include_in_schema=False)
    async def metrics_endpoint(request: Request) -> Response:
        """Serve OpenMetrics text exposition carrying TraceID exemplars for Prometheus."""
        state: AppState = request.app.state.aegis
        payload, content_type = state.metrics.render_openmetrics()
        return Response(content=payload, media_type=content_type)

    app.include_router(v1_router)
    _configure_openapi(app)
    return app
