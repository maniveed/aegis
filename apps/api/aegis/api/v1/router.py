"""Versioned /v1 API router composition with global RBAC enforcement."""

from fastapi import APIRouter, Depends

from aegis.api.v1.api_keys import router as api_keys_router
from aegis.api.v1.audit import router as audit_router
from aegis.api.v1.chat import router as chat_router
from aegis.api.v1.conversations import router as conversations_router
from aegis.api.v1.documents import router as documents_router
from aegis.api.v1.events import router as events_router
from aegis.api.v1.guardrails import router as guardrails_router
from aegis.api.v1.health import router as health_router
from aegis.api.v1.me import router as me_router
from aegis.api.v1.platform_costs import router as platform_costs_router
from aegis.api.v1.platform_tenants import router as platform_tenants_router
from aegis.api.v1.search import router as search_router
from aegis.api.v1.usage import router as usage_router
from aegis.core.auth import enforce_route_policy

v1_router = APIRouter(
    prefix="/v1",
    dependencies=[Depends(enforce_route_policy)],
)
v1_router.include_router(health_router)
v1_router.include_router(me_router)
v1_router.include_router(api_keys_router)
v1_router.include_router(documents_router)
v1_router.include_router(search_router)
v1_router.include_router(conversations_router)
v1_router.include_router(chat_router)
v1_router.include_router(guardrails_router)
v1_router.include_router(usage_router)
v1_router.include_router(audit_router)
v1_router.include_router(events_router)
v1_router.include_router(platform_tenants_router)
v1_router.include_router(platform_costs_router)
