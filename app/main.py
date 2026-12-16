"""FastAPI application factory.

Run with:  uvicorn app.main:create_app --factory
(OTP_HMAC_SECRET must be set in the environment.)
"""

from __future__ import annotations

import logging
import secrets
from typing import Any

from fastapi import Depends, FastAPI, Request, Security
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.client_ip import resolve_client_ip
from app.clock import Clock, system_clock
from app.config import ConfigError, Settings
from app.db import connect, init_db
from app.errors import OTPError, Unauthorized
from app.phone import PHONE_FORMAT_HELP
from app.schemas import (
    ErrorResponse,
    HealthResponse,
    SendRequest,
    SendResponse,
    VerifyRequest,
    VerifyResponse,
)
from app.sender import MockSender, Sender
from app.service import OTPService

API_DESCRIPTION = """
One-time password (OTP) service for Saudi mobile numbers.

**Authentication**: `/otp/send` and `/otp/verify` require an `X-API-Key` header.
`/health` does not.

**Flow**
1. `POST /otp/send` with a phone number. You get a `request_id`; a 6-digit code is sent to the phone.
2. `POST /otp/verify` with the `request_id` and the code.

**Rules**
- Codes expire 5 minutes after sending.
- 5 wrong attempts lock a code; request a new one.
- Send limits (defaults; configurable): 3 per phone number per 10 minutes, 10 per client IP
  per 10 minutes, 100 per minute across all callers. Exceeding any returns `429` with
  `Retry-After`; `error.limit_scope` says which one.
- Sending a new code invalidates earlier unused codes for that phone.
- A code can be verified only once.

**Errors** always have the shape `{"error": {"code": "...", "message": "..."}}`.
Branch on `error.code`; `error.message` explains what to do next.
"""


def _error_example(code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, **extra}}


def _error_response(description: str, **examples: dict[str, Any]) -> dict[str, Any]:
    return {
        "model": ErrorResponse,
        "description": description,
        "content": {
            "application/json": {
                "examples": {name: {"value": value} for name, value in examples.items()}
            }
        },
    }


UNAUTHORIZED_RESPONSE = _error_response(
    "Missing or invalid API key. Checked before the request body is validated.",
    unauthorized=_error_example(
        "UNAUTHORIZED",
        "Missing or invalid API key. Send your API key in the X-API-Key header.",
    ),
)

SEND_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: UNAUTHORIZED_RESPONSE,
    422: _error_response(
        "Phone number is missing or not a valid Saudi mobile number.",
        invalid_phone=_error_example(
            "INVALID_PHONE",
            PHONE_FORMAT_HELP,
            details=[{"field": "phone", "message": PHONE_FORMAT_HELP}],
        ),
    ),
    429: _error_response(
        "A send limit was hit. `error.limit_scope` says which (phone, ip or global). Wait "
        "`retry_after_seconds` (also in the `Retry-After` header) before sending again.",
        phone_limit=_error_example(
            "RATE_LIMITED",
            "Too many codes requested for this phone number (max 3 per 10 minutes). "
            "Try again in 412 seconds.",
            retry_after_seconds=412,
            limit_scope="phone",
        ),
        ip_limit=_error_example(
            "RATE_LIMITED",
            "Too many codes requested from your IP address (max 10 per 10 minutes). "
            "Try again in 95 seconds.",
            retry_after_seconds=95,
            limit_scope="ip",
        ),
        global_limit=_error_example(
            "RATE_LIMITED",
            "The service is sending too many codes right now across all callers "
            "(max 100 per 1 minute). Try again in 12 seconds.",
            retry_after_seconds=12,
            limit_scope="global",
        ),
    ),
}

VERIFY_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: UNAUTHORIZED_RESPONSE,
    400: _error_response(
        "Wrong code. The code stays usable while `attempts_remaining` > 0.",
        invalid_code=_error_example(
            "INVALID_CODE",
            "The code is incorrect. 3 attempt(s) remaining before this code is locked.",
            attempts_remaining=3,
        ),
    ),
    404: _error_response(
        "Unknown request_id.",
        not_found=_error_example(
            "REQUEST_NOT_FOUND",
            "No OTP request exists with this request_id. Check the value returned by "
            "POST /otp/send, or request a new code.",
        ),
    ),
    409: _error_response(
        "The code was already verified successfully; codes are single-use.",
        already_used=_error_example(
            "OTP_ALREADY_USED",
            "This code was already verified and cannot be used again. Request a new code "
            "with POST /otp/send if you need to verify again.",
        ),
    ),
    410: _error_response(
        "The code can no longer be used: it expired, or a newer code replaced it.",
        expired=_error_example(
            "OTP_EXPIRED", "This code has expired. Request a new code with POST /otp/send."
        ),
        superseded=_error_example(
            "OTP_SUPERSEDED",
            "A newer code was sent to this phone number, so this one no longer works. "
            "Use the request_id from the most recent POST /otp/send.",
        ),
    ),
    422: _error_response(
        "Request body is malformed (e.g. code is not exactly 6 digits). "
        "Does not count as an attempt.",
        invalid_code_format=_error_example(
            "INVALID_CODE_FORMAT",
            "Code must be exactly 6 digits, sent as a string (e.g. \"042917\").",
            details=[{"field": "code", "message": "String should match pattern '^[0-9]{6}$'"}],
        ),
    ),
    423: _error_response(
        "Too many wrong attempts; the code is locked permanently. Request a new code.",
        locked=_error_example(
            "OTP_LOCKED",
            "This code is locked after too many wrong attempts. Request a new code with "
            "POST /otp/send.",
            attempts_remaining=0,
        ),
    ),
}


def _error_json(status: int, code: str, message: str, headers=None, **extra: Any) -> JSONResponse:
    body = {"code": code, "message": message}
    body.update({k: v for k, v in extra.items() if v is not None})
    return JSONResponse(status_code=status, content={"error": body}, headers=headers)


def _register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(OTPError)
    async def otp_error_handler(_: Request, exc: OTPError) -> JSONResponse:
        return _error_json(exc.status_code, exc.code, exc.message, exc.headers or None, **exc.extra)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = []
        fields = set()
        for err in exc.errors():
            loc = [str(p) for p in err.get("loc", ()) if p != "body"]
            field = ".".join(loc) or "body"
            fields.add(field)
            msg = err.get("msg", "Invalid value")
            if field == "phone" and err.get("type") != "missing":
                msg = PHONE_FORMAT_HELP
            details.append({"field": field, "message": msg})

        if fields == {"phone"}:
            return _error_json(422, "INVALID_PHONE", PHONE_FORMAT_HELP, details=details)
        if fields == {"code"}:
            return _error_json(
                422,
                "INVALID_CODE_FORMAT",
                "Code must be exactly 6 digits, sent as a string (e.g. \"042917\").",
                details=details,
            )
        return _error_json(
            422,
            "VALIDATION_ERROR",
            "The request body is invalid. See `details` for each field that failed.",
            details=details,
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        codes = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}
        return _error_json(
            exc.status_code,
            codes.get(exc.status_code, "HTTP_ERROR"),
            str(exc.detail),
            getattr(exc, "headers", None),
        )


api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="API key for this service (server-side value: OTP_API_KEY).",
)


def create_app(
    settings: Settings | None = None,
    clock: Clock = system_clock,
    sender: Sender | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()  # fails fast without OTP_HMAC_SECRET
    sender = sender or MockSender(log_codes=settings.debug_log_codes)
    if settings.is_production and isinstance(sender, MockSender):
        raise ConfigError(
            "ENV=production but the mock SMS sender is active, so no real SMS would be sent. "
            "Configure a real SMS sender, or unset ENV for development."
        )
    if isinstance(sender, MockSender) and sender.log_codes:
        logging.getLogger("otp").warning(
            "OTP_DEBUG_LOG_CODES=true: plain OTP codes will be written to the logs."
        )
    init_db(settings.db_path)
    service = OTPService(settings, clock, sender)

    app = FastAPI(title="OTP Service", version="0.1.0", description=API_DESCRIPTION)
    _register_error_handlers(app)
    expected_key = settings.api_key.encode()

    def require_api_key(provided: str | None = Security(api_key_header)) -> None:
        # Compare bytes: compare_digest rejects non-ASCII str, which would be a 500.
        if provided is None or not secrets.compare_digest(provided.encode(), expected_key):
            raise Unauthorized()

    @app.get(
        "/health",
        operation_id="health",
        summary="Health check",
        description="Returns 200 when the service and its database are reachable.",
        response_model=HealthResponse,
        responses={503: _error_response(
            "Database unreachable.",
            unavailable=_error_example("SERVICE_UNAVAILABLE", "Database is not reachable."),
        )},
        tags=["health"],
    )
    def health() -> Any:
        try:
            conn = connect(settings.db_path)
            try:
                conn.execute("SELECT 1").fetchone()
            finally:
                conn.close()
        except Exception:
            logging.getLogger("otp").exception("Health check failed")
            return _error_json(503, "SERVICE_UNAVAILABLE", "Database is not reachable.")
        return {"status": "ok", "database": "ok"}

    @app.post(
        "/otp/send",
        operation_id="sendOtp",
        summary="Send a one-time code to a Saudi mobile number",
        description=(
            "Generates a 6-digit code, sends it to the phone (mock sender: logged, not SMS), "
            "and returns a `request_id` for verification. The code expires in 5 minutes. "
            "Any earlier unused code for the same phone stops working. "
            "Rate limited per phone number, per client IP and globally (see 429)."
        ),
        status_code=201,
        response_model=SendResponse,
        responses=SEND_RESPONSES,
        dependencies=[Depends(require_api_key)],
        tags=["otp"],
    )
    def send_otp(body: SendRequest, request: Request) -> Any:
        client_ip = resolve_client_ip(request, settings.trust_proxy)
        result = service.send(body.phone, client_ip)
        return {"request_id": result.request_id, "phone": body.phone, "expires_in": result.expires_in}

    @app.post(
        "/otp/verify",
        operation_id="verifyOtp",
        summary="Verify a one-time code",
        description=(
            "Checks the code for a `request_id`. On success returns `{\"verified\": true}` and "
            "the code cannot be used again. On failure returns an error whose `error.code` "
            "tells you whether to retry (INVALID_CODE, with `attempts_remaining`) or request "
            "a new code (OTP_EXPIRED, OTP_LOCKED, OTP_SUPERSEDED, OTP_ALREADY_USED)."
        ),
        response_model=VerifyResponse,
        responses=VERIFY_RESPONSES,
        dependencies=[Depends(require_api_key)],
        tags=["otp"],
    )
    def verify_otp(body: VerifyRequest) -> Any:
        service.verify(body.request_id, body.code)
        return {"verified": True}

    return app
