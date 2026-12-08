"""RFC 9457 Problem Details error model, stable error codes, and handlers."""

import logging
from collections.abc import Sequence
from enum import StrEnum

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from aegis.core.logging import get_request_id

logger = logging.getLogger("aegis.errors")

PROBLEM_MEDIA_TYPE = "application/problem+json"


class ErrorCode(StrEnum):
    """Stable machine-readable error codes returned in problem+json payloads."""

    INTERNAL_ERROR = "internal_error"
    VALIDATION_ERROR = "validation_error"
    HTTP_ERROR = "http_error"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    BAD_REQUEST = "bad_request"
    UNAUTHORIZED = "unauthorized"
    FORBIDDEN = "forbidden"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    RATE_LIMITED = "rate_limited"
    BUDGET_EXCEEDED = "budget_exceeded"
    GUARDRAIL_BLOCKED = "guardrail_blocked"
    KEY_SHREDDED = "key_shredded"


class ProblemDetail(BaseModel):
    """RFC 9457 problem+json response schema."""

    type: str
    title: str
    status: int
    detail: str
    instance: str
    code: ErrorCode
    request_id: str | None = None
    reason_codes: list[str] | None = None
    errors: list[dict[str, str]] | None = None


class AegisError(Exception):
    """Application exception rendered directly as an RFC 9457 problem response."""

    def __init__(
        self,
        *,
        status_code: int,
        code: ErrorCode,
        title: str,
        detail: str,
        problem_type: str | None = None,
        reason_codes: Sequence[str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        """Store safe, secret-free error metadata for HTTP serialization."""
        super().__init__(detail)
        self.status_code = status_code
        self.code = code
        self.title = title
        self.detail = detail
        self.problem_type = problem_type or f"urn:aegis:error:{code.value}"
        self.reason_codes = list(reason_codes) if reason_codes is not None else None
        self.headers = dict(headers) if headers is not None else None


def _resolve_request_id(request: Request) -> str | None:
    state_request_id = getattr(request.state, "request_id", None)
    if isinstance(state_request_id, str) and state_request_id:
        return state_request_id
    return get_request_id()


def build_problem_response(
    *,
    request: Request,
    status_code: int,
    code: ErrorCode,
    title: str,
    detail: str,
    problem_type: str | None = None,
    reason_codes: Sequence[str] | None = None,
    errors: list[dict[str, str]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Create a consistent RFC 9457 JSONResponse with request correlation."""
    request_id = _resolve_request_id(request)
    payload = ProblemDetail(
        type=problem_type or f"urn:aegis:error:{code.value}",
        title=title,
        status=status_code,
        detail=detail,
        instance=str(request.url.path),
        code=code,
        request_id=request_id,
        reason_codes=list(reason_codes) if reason_codes is not None else None,
        errors=errors,
    )
    response_headers = dict(headers) if headers else {}
    if request_id and "x-request-id" not in {k.lower() for k in response_headers}:
        response_headers["X-Request-ID"] = request_id
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(exclude_none=True),
        media_type=PROBLEM_MEDIA_TYPE,
        headers=response_headers or None,
    )


def _status_to_error_code(status_code: int) -> ErrorCode:
    mapping = {
        400: ErrorCode.BAD_REQUEST,
        401: ErrorCode.UNAUTHORIZED,
        403: ErrorCode.FORBIDDEN,
        404: ErrorCode.NOT_FOUND,
        409: ErrorCode.CONFLICT,
        402: ErrorCode.BUDGET_EXCEEDED,
        422: ErrorCode.VALIDATION_ERROR,
        429: ErrorCode.RATE_LIMITED,
        503: ErrorCode.DEPENDENCY_UNAVAILABLE,
    }
    return mapping.get(status_code, ErrorCode.HTTP_ERROR)


def register_exception_handlers(app: FastAPI) -> None:
    """Attach RFC 9457 problem+json handlers across all error paths."""

    @app.exception_handler(AegisError)
    async def handle_aegis_error(request: Request, exc: AegisError) -> JSONResponse:
        return build_problem_response(
            request=request,
            status_code=exc.status_code,
            code=exc.code,
            title=exc.title,
            detail=exc.detail,
            problem_type=exc.problem_type,
            reason_codes=exc.reason_codes,
            headers=exc.headers,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "Request failed"
        code = _status_to_error_code(exc.status_code)
        return build_problem_response(
            request=request,
            status_code=exc.status_code,
            code=code,
            title=detail,
            detail=detail,
            headers=dict(exc.headers) if exc.headers else None,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        # Strip raw input values so secrets or PII in malformed payloads are never echoed back.
        safe_errors: list[dict[str, str]] = [
            {
                "loc": ".".join(str(part) for part in err.get("loc", ())),
                "msg": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return build_problem_response(
            request=request,
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            title="Request validation failed",
            detail="One or more request parameters failed validation.",
            errors=safe_errors,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        request_id = _resolve_request_id(request)
        logger.exception(
            "Unhandled exception while handling request",
            extra={"exc_type": type(exc).__name__, "request_id": request_id},
        )
        return build_problem_response(
            request=request,
            status_code=500,
            code=ErrorCode.INTERNAL_ERROR,
            title="Internal server error",
            detail="An unexpected internal error occurred.",
        )
