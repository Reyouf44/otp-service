"""Error codes returned by the API. Every message says what to do next."""

from __future__ import annotations

from typing import Any


class OTPError(Exception):
    status_code: int = 400
    code: str = "OTP_ERROR"

    def __init__(
        self,
        message: str,
        *,
        extra: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.extra = extra or {}
        self.headers = headers or {}


class Unauthorized(OTPError):
    status_code = 401
    code = "UNAUTHORIZED"

    def __init__(self) -> None:
        super().__init__(
            "Missing or invalid API key. Send your API key in the X-API-Key header."
        )


def format_window(seconds: int) -> str:
    if seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"
    return f"{seconds} seconds"


class RateLimited(OTPError):
    status_code = 429
    code = "RATE_LIMITED"

    _SUBJECT = {
        "phone": "Too many codes requested for this phone number",
        "ip": "Too many codes requested from your IP address",
        "global": "The service is sending too many codes right now across all callers",
    }

    def __init__(self, scope: str, retry_after: int, max_sends: int, window_seconds: int) -> None:
        super().__init__(
            f"{self._SUBJECT[scope]} (max {max_sends} per {format_window(window_seconds)}). "
            f"Try again in {retry_after} seconds.",
            extra={"retry_after_seconds": retry_after, "limit_scope": scope},
            headers={"Retry-After": str(retry_after)},
        )


class RequestNotFound(OTPError):
    status_code = 404
    code = "REQUEST_NOT_FOUND"

    def __init__(self) -> None:
        super().__init__(
            "No OTP request exists with this request_id. Check the value returned by "
            "POST /otp/send, or request a new code."
        )


class InvalidCode(OTPError):
    status_code = 400
    code = "INVALID_CODE"

    def __init__(self, attempts_remaining: int) -> None:
        super().__init__(
            f"The code is incorrect. {attempts_remaining} attempt(s) remaining before "
            "this code is locked.",
            extra={"attempts_remaining": attempts_remaining},
        )


class OTPLocked(OTPError):
    status_code = 423
    code = "OTP_LOCKED"

    def __init__(self) -> None:
        super().__init__(
            "This code is locked after too many wrong attempts. "
            "Request a new code with POST /otp/send.",
            extra={"attempts_remaining": 0},
        )


class OTPExpired(OTPError):
    status_code = 410
    code = "OTP_EXPIRED"

    def __init__(self) -> None:
        super().__init__("This code has expired. Request a new code with POST /otp/send.")


class OTPSuperseded(OTPError):
    status_code = 410
    code = "OTP_SUPERSEDED"

    def __init__(self) -> None:
        super().__init__(
            "A newer code was sent to this phone number, so this one no longer works. "
            "Use the request_id from the most recent POST /otp/send."
        )


class OTPAlreadyUsed(OTPError):
    status_code = 409
    code = "OTP_ALREADY_USED"

    def __init__(self) -> None:
        super().__init__(
            "This code was already verified and cannot be used again. "
            "Request a new code with POST /otp/send if you need to verify again."
        )
