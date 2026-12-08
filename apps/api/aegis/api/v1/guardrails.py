"""Tenant-scoped signed guardrail policy management, events, and quarantine inspection."""

import asyncio
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.auth import Principal, get_current_principal
from aegis.core.errors import AegisError, ErrorCode
from aegis.core.idempotency import (
    compute_request_hash,
    extract_idempotency_key,
    lookup_idempotent_response,
    store_idempotent_response,
)
from aegis.core.logging import get_request_id
from aegis.core.rbac import Permission, requires
from aegis.core.state import AppState
from aegis.core.tenancy import get_tenant_session
from aegis.db.repositories import (
    AuditLogRepository,
    DocumentRepository,
    GuardrailEventRepository,
    GuardrailPolicyRepository,
)
from aegis.guard.contracts import GuardrailError, TenantGuardrailPolicy
from aegis.guard.policy_service import DEFAULT_POLICY_YAML
from aegis.privacy.service import PiiDetectorError

router = APIRouter(prefix="/guardrails", tags=["guardrails"])


class GuardrailPolicyResponse(BaseModel):
    """Signed active YAML guardrail policy state for the caller's TenantContext."""

    version: int
    key_id: str
    signature_hmac: str
    policy_yaml: str
    parsed: TenantGuardrailPolicy
    created_at: datetime | None = None


class UpdateGuardrailPolicyRequest(BaseModel):
    """YAML policy payload to validate, sign with HMAC-SHA256, and hot-reload."""

    policy_yaml: str = Field(min_length=1, max_length=65_536)


class ReloadPolicyResponse(BaseModel):
    """Hot-reload confirmation returned to tenant administrators."""

    version: int
    reloaded: bool


class GuardrailEventResponse(BaseModel):
    """Masked guardrail verdict event emitted across L0-L5."""

    id: UUID
    layer: str
    action: str
    severity: str
    reason_codes: list[str]
    classifier_score: float | None
    masked_excerpt: str | None
    policy_version: int
    request_id: str | None
    conversation_id: UUID | None
    document_id: UUID | None
    chunk_id: UUID | None
    created_at: datetime


class QuarantinedChunkResponse(BaseModel):
    """Admin-only view of L4-quarantined document chunk excluded from retrieval."""

    chunk_id: UUID
    document_id: UUID
    document_title: str
    chunk_index: int
    quarantine_layer: str | None
    quarantine_reason: str | None
    quarantined_at: datetime | None
    text: str


@router.get(
    "/policy",
    operation_id="getGuardrailPolicy",
    response_model=GuardrailPolicyResponse,
)
@requires(Permission.GUARDRAIL_EDIT)
async def get_guardrail_policy(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> GuardrailPolicyResponse:
    """Return active verified YAML policy (or default baseline) for the caller's tenant."""
    state: AppState = request.app.state.aegis
    try:
        parsed = await state.guardrail_engine.policy_service.get_active_policy(session)
    except GuardrailError as exc:
        raise AegisError(
            status_code=503,
            code=ErrorCode.DEPENDENCY_UNAVAILABLE,
            title="Guardrail policy integrity error",
            detail="Stored guardrail policy signature verification failed.",
        ) from exc

    row = await GuardrailPolicyRepository.get_active_policy(session)
    if row is None:
        return GuardrailPolicyResponse(
            version=parsed.version,
            key_id="default",
            signature_hmac="",
            policy_yaml=DEFAULT_POLICY_YAML,
            parsed=parsed,
            created_at=None,
        )
    return GuardrailPolicyResponse(
        version=row.version,
        key_id=row.key_id,
        signature_hmac=row.signature_hmac,
        policy_yaml=row.policy_yaml,
        parsed=parsed,
        created_at=row.created_at,
    )


@router.put(
    "/policy",
    operation_id="updateGuardrailPolicy",
    response_model=GuardrailPolicyResponse,
)
@requires(Permission.GUARDRAIL_EDIT)
async def update_guardrail_policy(
    payload: UpdateGuardrailPolicyRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> GuardrailPolicyResponse | JSONResponse:
    """Validate, HMAC-sign, store new policy version, hot-reload cache, and audit."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash(payload.model_dump(mode="json"))
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="PUT:/v1/guardrails/policy",
            idempotency_key=idem_key,
            request_hash=req_hash,
            metrics=state.metrics,
        )
        if cached is not None:
            return JSONResponse(
                status_code=cached[0],
                content=cached[1],
                headers={"X-Idempotency-Replayed": "true"},
            )
    try:
        row = await state.guardrail_engine.policy_service.save_signed_policy(
            session,
            policy_yaml=payload.policy_yaml,
            created_by_user_id=principal.user_id,
        )
        parsed = await state.guardrail_engine.policy_service.get_active_policy(
            session,
            force_reload=True,
        )
    except GuardrailError as exc:
        raise AegisError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Invalid guardrail policy YAML",
            detail=str(exc),
        ) from exc

    actor = (
        f"user:{principal.user_id}"
        if principal.user_id is not None
        else f"subject:{principal.subject}"
    )
    await AuditLogRepository.append_event(
        session,
        actor=actor,
        action="guardrail.policy_updated",
        resource=f"guardrail_policy:{row.id}",
        trace_id=get_request_id(),
        metadata={"version": row.version, "key_id": row.key_id},
    )
    policy_resp = GuardrailPolicyResponse(
        version=row.version,
        key_id=row.key_id,
        signature_hmac=row.signature_hmac,
        policy_yaml=row.policy_yaml,
        parsed=parsed,
        created_at=row.created_at,
    )
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="PUT:/v1/guardrails/policy",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_json=policy_resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return policy_resp


@router.post(
    "/policy/reload",
    operation_id="reloadGuardrailPolicy",
    response_model=ReloadPolicyResponse,
)
@requires(Permission.GUARDRAIL_EDIT)
async def reload_guardrail_policy(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
) -> ReloadPolicyResponse | JSONResponse:
    """Evict cached policy for TenantContext and hot-reload verified policy from DB."""
    state: AppState = request.app.state.aegis
    idem_key = extract_idempotency_key(request)
    req_hash = compute_request_hash({"reload": True})
    if idem_key is not None:
        cached = await lookup_idempotent_response(
            session,
            endpoint="POST:/v1/guardrails/policy/reload",
            idempotency_key=idem_key,
            request_hash=req_hash,
            metrics=state.metrics,
        )
        if cached is not None:
            return JSONResponse(
                status_code=cached[0],
                content=cached[1],
                headers={"X-Idempotency-Replayed": "true"},
            )
    state.guardrail_engine.policy_service.invalidate_current_tenant()
    try:
        parsed = await state.guardrail_engine.policy_service.get_active_policy(
            session,
            force_reload=True,
        )
    except GuardrailError as exc:
        raise AegisError(
            status_code=503,
            code=ErrorCode.DEPENDENCY_UNAVAILABLE,
            title="Guardrail policy integrity error",
            detail="Stored guardrail policy signature verification failed.",
        ) from exc
    reload_resp = ReloadPolicyResponse(version=parsed.version, reloaded=True)
    if idem_key is not None:
        await store_idempotent_response(
            session,
            endpoint="POST:/v1/guardrails/policy/reload",
            idempotency_key=idem_key,
            request_hash=req_hash,
            status_code=200,
            response_json=reload_resp.model_dump(mode="json"),
            ttl_seconds=state.settings.idempotency_ttl_seconds,
        )
    return reload_resp


@router.get(
    "/events",
    operation_id="listGuardrailEvents",
    response_model=list[GuardrailEventResponse],
)
@requires(Permission.AUDIT_READ)
async def list_guardrail_events(
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
    layer: Annotated[str | None, Query(max_length=16)] = None,
    action: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[GuardrailEventResponse]:
    """List masked guardrail enforcement events scoped strictly to TenantContext."""
    rows = await GuardrailEventRepository.list_events(
        session,
        layer=layer,
        action=action,
        limit=limit,
        offset=offset,
    )
    return [
        GuardrailEventResponse(
            id=row.id,
            layer=row.layer,
            action=row.action,
            severity=row.severity,
            reason_codes=list(row.reason_codes),
            classifier_score=row.classifier_score,
            masked_excerpt=row.masked_excerpt,
            policy_version=row.policy_version,
            request_id=row.request_id,
            conversation_id=row.conversation_id,
            document_id=row.document_id,
            chunk_id=row.chunk_id,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.get(
    "/quarantined-chunks",
    operation_id="listQuarantinedChunks",
    response_model=list[QuarantinedChunkResponse],
)
@requires(Permission.GUARDRAIL_EDIT)
async def list_quarantined_chunks(
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_tenant_session)],
    document_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[QuarantinedChunkResponse]:
    """Inspect L4-quarantined document chunks visible exclusively to tenant admins."""
    state: AppState = request.app.state.aegis
    rows = await DocumentRepository.list_quarantined_chunks(
        session,
        state.key_provider,
        document_id=document_id,
        limit=limit,
        offset=offset,
    )
    if not rows:
        return []

    can_reveal = Permission.PII_REVEAL in principal.effective_permissions
    texts_out: list[str]
    if can_reveal:
        texts_out = [txt for _, _, txt in rows]
    else:
        try:
            masked = await asyncio.wait_for(
                asyncio.to_thread(
                    state.pii_engine.mask_batch_ephemeral,
                    [txt for _, _, txt in rows],
                    format_preserving=state.settings.pii_format_preserving_default,
                ),
                timeout=state.settings.pii_detector_timeout_seconds,
            )
            texts_out = list(masked.masked_texts)
        except (TimeoutError, PiiDetectorError) as exc:
            raise AegisError(
                status_code=503,
                code=ErrorCode.DEPENDENCY_UNAVAILABLE,
                title="Sensitive data protection unavailable",
                detail="Quarantined chunk inspection refused because PII inspection failed safely.",
            ) from exc

    return [
        QuarantinedChunkResponse(
            chunk_id=chunk.id,
            document_id=chunk.document_id,
            document_title=doc_title,
            chunk_index=chunk.chunk_index,
            quarantine_layer=chunk.quarantine_layer,
            quarantine_reason=chunk.quarantine_reason,
            quarantined_at=chunk.quarantined_at,
            text=txt_out,
        )
        for (chunk, doc_title, _), txt_out in zip(rows, texts_out, strict=True)
    ]
